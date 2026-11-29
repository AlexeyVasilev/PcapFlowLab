#include "app/session/CaptureSession.h"
#include "app/session/DhcpSummaryPresentation.h"
#include "app/session/SessionFlowHelpers.h"
#include "app/session/ProtocolPathPresentation.h"
#include "app/session/PacketLocatorAccess.h"
#include "app/session/SelectedFlowPacketAccess.h"
#include "app/session/UnrecognizedPacketAccess.h"
#include "app/session/SelectedStreamItemDataPresentation.h"
#include "app/session/SelectedFlowPacketSemantics.h"
#include "app/session/SessionFormatting.h"
#include "app/session/SessionHttpReconstruction.h"
#include "app/session/SessionOpenHelpers.h"
#include "app/session/SessionQuicPresentation.h"
#include "app/session/SessionTlsPresentation.h"
#include "app/session/SessionTcpStreamSupport.h"

#include <algorithm>
#include <cassert>
#include <chrono>
#include <array>
#include <cctype>
#include <fstream>
#include <iostream>
#include <iomanip>
#include <limits>
#include <map>
#include <memory>
#include <span>
#include <sstream>
#include <string_view>
#include <tuple>
#include <utility>
#include <variant>

#include "../../../core/open_context.h"
#include "core/decode/PacketDecodeSupport.h"
#include "core/debug_logging.h"
#include "core/dissection/RuntimeDissection.h"
#include "core/index/CaptureIndex.h"
#include "core/index/CaptureIndexReader.h"
#include "core/index/CaptureIndexWriter.h"
#include "core/index/Serialization.h"
#include "core/reassembly/ReassemblyService.h"
#include "core/io/CaptureFilePacketReader.h"
#include "core/io/PcapNgReader.h"
#include "core/io/PcapReader.h"
#include "core/services/CaptureImportApplication.h"
#include "core/services/CaptureImporter.h"
#include "core/services/DhcpInspectionParser.h"
#include "core/services/DnsPacketProtocolAnalyzer.h"
#include "core/services/FlowExportService.h"
#include "core/services/FlowAnalysisService.h"
#include "core/services/FlowHintService.h"
#include "core/services/HexDumpService.h"
#include "core/services/HttpPacketProtocolAnalyzer.h"
#include "core/services/PacketDetailsService.h"
#include "core/services/PacketPayloadService.h"
#include "core/services/PerfOpenLogger.h"
#include "core/services/QuicPacketProtocolAnalyzer.h"
#include "core/services/TlsInspectionParser.h"
#include "core/services/TlsPacketProtocolAnalyzer.h"

namespace pfl {

namespace {

constexpr std::size_t kSelectedFlowPacketCacheMaxBytes = 16U * 1024U * 1024U;
constexpr std::size_t kSelectedFlowFullPacketCacheMaxBytes = 8U * 1024U * 1024U;
constexpr std::size_t kCaptureGeneralStatisticsTopSummaryCapacity = 20U;

using session_detail::ListedConnectionRef;
using session_detail::build_basic_protocol_details_text;
using session_detail::build_dhcp_stream_label;
using session_detail::build_open_failure_message;
using session_detail::collect_packets;
using session_detail::fallback_open_failure;
using session_detail::build_tls_stream_items_for_packet;
using session_detail::build_http_stream_items_from_reassembly;
using session_detail::build_tls_stream_items_from_reassembly;
using session_detail::format_ipv4_address;
using session_detail::format_ipv6_address;
using session_detail::format_packet_timestamp;
using session_detail::format_tcp_flags_text;
using session_detail::list_connections;
using session_detail::log_open_result;
using session_detail::make_flow_row;
using session_detail::packet_count;
using session_detail::protocol_id;
using session_detail::effective_protocol_hint;
using session_detail::find_quic_client_initial_connection_id_for_packets;
using session_detail::find_quic_client_initial_connection_id_for_bounded_runtime_packet_source_result;
using session_detail::has_confirming_quic_long_header_for_packets;
using session_detail::build_quic_presentation_for_selected_direction;
using session_detail::build_quic_stream_packet_presentation;
using session_detail::QuicInitialConnectionIdDiscoveryStatus;
using session_detail::QuicPresentationResult;
using session_detail::analyze_selected_flow_tcp_payload_suppression;
using session_detail::collect_suspected_tcp_retransmission_packet_indices;
using session_detail::total_bytes;

using session_detail::format_quic_presentation_enrichment;
using session_detail::format_quic_presentation_protocol_text;
constexpr std::string_view kNoProtocolDetailsMessage = "No protocol-specific details available for this packet.";
constexpr std::string_view kUnavailableProtocolDetailsMessage = "Protocol details unavailable for this packet.";
constexpr std::string_view kFragmentedProtocolDetailsMessage = "Protocol details are unavailable for fragmented packets until reassembly is implemented.";
constexpr std::string_view kDirectionAToB = "A\xE2\x86\x92" "B";
constexpr std::string_view kDirectionBToA = "B\xE2\x86\x92" "A";
constexpr std::string_view kCompactLabelSeparator = " \xE2\x80\xA2 ";

using FlowDirectionalKey = std::variant<FlowKeyV4, FlowKeyV6>;

std::optional<std::vector<session_detail::CanonicalFlowMetadata>> build_v16_flow_catalog(
    const CaptureIndexV16MetadataTier& metadata
) {
    std::vector<session_detail::CanonicalFlowMetadata> flows(metadata.connection_count());
    std::vector<bool> occupied(metadata.connection_count(), false);

    const auto append_flow = [&](auto&& row) -> bool {
        auto flow = session_detail::make_canonical_flow_metadata(row);
        if (!flow.has_value() || flow->canonical_index >= flows.size() || occupied[flow->canonical_index]) {
            return false;
        }
        occupied[flow->canonical_index] = true;
        flows[flow->canonical_index] = std::move(*flow);
        return true;
    };

    for (const auto& row : metadata.ipv4_connections) {
        if (!append_flow(row)) {
            return std::nullopt;
        }
    }
    for (const auto& row : metadata.ipv6_connections) {
        if (!append_flow(row)) {
            return std::nullopt;
        }
    }
    if (std::any_of(occupied.begin(), occupied.end(), [](const bool value) { return !value; })) {
        return std::nullopt;
    }
    return flows;
}

bool protocol_path_has_exact_prefix(const ProtocolPath& path, const ProtocolPath& prefix) noexcept {
    if (prefix.size() > path.size()) {
        return false;
    }
    for (std::size_t index = 0U; index < prefix.size(); ++index) {
        if (path[index] != prefix[index]) {
            return false;
        }
    }
    return true;
}

bool protocol_path_has_kind_prefix(const ProtocolPath& path, const ProtocolPath& prefix) noexcept {
    if (prefix.size() > path.size()) {
        return false;
    }
    for (std::size_t index = 0U; index < prefix.size(); ++index) {
        if (path[index].kind != prefix[index].kind) {
            return false;
        }
    }
    return true;
}

bool terminal_path_belongs_to_summary_row(
    const ProtocolPathStatisticsMode mode,
    const ProtocolPathStatisticsRow& row,
    const ProtocolPath& terminal_path
) noexcept {
    switch (mode) {
    case ProtocolPathStatisticsMode::kind_overview:
        return protocol_path_has_kind_prefix(terminal_path, row.path);
    case ProtocolPathStatisticsMode::identity_tree:
        return protocol_path_has_exact_prefix(terminal_path, row.path);
    case ProtocolPathStatisticsMode::terminal_paths:
        return terminal_path == row.path;
    case ProtocolPathStatisticsMode::identity_tree_ip_context:
        return false;
    }
    return false;
}

PacketRow make_packet_row(const PacketRef& packet, const std::string_view direction_text) {
    return PacketRow {
        .row_number = 0,
        .packet_index = packet.packet_index,
        .direction_text = std::string {direction_text},
        .timestamp_text = format_packet_timestamp(packet),
        .captured_length = packet.captured_length,
        .original_length = packet.original_length,
        .payload_length = 0U,
        .is_ip_fragmented = false,
        .tcp_flags_text = {},
    };
}

std::vector<std::uint8_t> extract_runtime_terminal_transport_payload(
    const PacketPayloadService& payload_service,
    const PacketRef& packet,
    const std::span<const std::uint8_t> packet_bytes,
    const std::optional<TerminalTransportPayloadBounds>& terminal_transport_payload_bounds
) {
    if (terminal_transport_payload_bounds.has_value()) {
        const auto payload = payload_service.extract_terminal_transport_payload_view(
            packet_bytes,
            *terminal_transport_payload_bounds
        );
        if (payload.found) {
            return std::vector<std::uint8_t>(payload.payload.begin(), payload.payload.end());
        }

        return {};
    }

    return payload_service.extract_transport_payload(packet_bytes, packet.data_link_type);
}

std::vector<std::uint8_t> extract_runtime_terminal_transport_payload(
    const PacketPayloadService& payload_service,
    const PacketRef& packet,
    const std::span<const std::uint8_t> packet_bytes
) {
    const auto facts = dissection::derive_runtime_dissection_facts(
        packet_bytes,
        packet.captured_length,
        packet.original_length,
        packet.data_link_type
    );
    return extract_runtime_terminal_transport_payload(
        payload_service,
        packet,
        packet_bytes,
        facts.terminal_transport_payload_bounds
    );
}

UnrecognizedPacketRow make_unrecognized_packet_row(
    const session_detail::UnrecognizedPacketAccessRow& row
) {
    const PacketRef packet {
        .packet_index = row.packet_index,
        .ts_sec = row.ts_sec,
        .ts_usec = row.ts_usec,
        .captured_length = row.captured_length,
        .original_length = row.original_length,
    };
    return UnrecognizedPacketRow {
        .row_number = row.row_number,
        .packet_index = row.packet_index,
        .timestamp_text = format_packet_timestamp(packet),
        .captured_length = row.captured_length,
        .original_length = row.original_length,
        .reason_text = row.reason_text,
    };
}

std::vector<UnrecognizedPacketRow> list_unrecognized_packets_from_source(
    const session_detail::UnrecognizedPacketAccessSource& source,
    const std::uint64_t offset,
    const std::uint64_t limit
) {
    const auto count_result = source.row_count();
    if (!count_result ||
        offset >= count_result.row_count ||
        limit == 0U) {
        return {};
    }

    const auto read_result = source.read_range(offset, limit);
    if (!read_result) {
        return {};
    }

    std::vector<UnrecognizedPacketRow> rows {};
    rows.reserve(read_result.rows.size());
    for (const auto& row : read_result.rows) {
        rows.push_back(make_unrecognized_packet_row(row));
    }

    return rows;
}

template <typename Connection>
void append_connection_storage_summary(const Connection& connection, CaptureStorageSummary& summary) {
    summary.connection_packet_refs += static_cast<std::uint64_t>(connection.flow_a.packets.size());
    summary.connection_packet_refs += static_cast<std::uint64_t>(connection.flow_b.packets.size());
}

struct StreamPacketCandidate {
    PacketRef packet {};
    std::string_view direction_text {};
    ProtocolId protocol {ProtocolId::unknown};
};

std::string fallback_stream_label(const ProtocolId protocol) {
    switch (protocol) {
    case ProtocolId::tcp:
        return "TCP Payload";
    case ProtocolId::udp:
        return "UDP Payload";
    default:
        return "Payload";
    }
}

GenericStreamItemSummaryDetails generic_stream_summary_for_protocol(
    const ProtocolId protocol,
    const std::string& diagnostic = {}
) {
    switch (protocol) {
    case ProtocolId::tcp:
        return GenericStreamItemSummaryDetails {
            .semantic_kind = GenericStreamItemSemanticKind::tcp_payload,
            .diagnostic = diagnostic,
        };
    case ProtocolId::udp:
        return GenericStreamItemSummaryDetails {
            .semantic_kind = GenericStreamItemSemanticKind::udp_payload,
            .diagnostic = diagnostic,
        };
    default:
        return GenericStreamItemSummaryDetails {
            .semantic_kind = GenericStreamItemSemanticKind::payload,
            .diagnostic = diagnostic,
        };
    }
}

std::string conservative_gap_diagnostic() {
    return "Earlier TCP bytes are missing, so later bytes are shown conservatively.";
}

std::optional<HttpStreamItemSummaryDetails> make_http_stream_summary_from_packet_details(
    const HttpDetails& details
) {
    switch (details.message_type) {
    case HttpMessageType::request:
        return HttpStreamItemSummaryDetails {
            .semantic_kind = HttpStreamItemSemanticKind::request,
            .method = details.method,
            .target = details.path,
            .version = details.version,
        };
    case HttpMessageType::response: {
        std::optional<std::uint16_t> status_code {};
        if (!details.status_code.empty() &&
            std::all_of(details.status_code.begin(), details.status_code.end(), [](const char character) {
                return std::isdigit(static_cast<unsigned char>(character)) != 0;
            })) {
            status_code = static_cast<std::uint16_t>(std::stoi(details.status_code));
        }
        return HttpStreamItemSummaryDetails {
            .semantic_kind = HttpStreamItemSemanticKind::response,
            .version = details.version,
            .status_code = status_code,
            .reason_phrase = details.reason_phrase,
        };
    }
    case HttpMessageType::unknown:
    default:
        return std::nullopt;
    }
}

std::string dns_stream_label(const DnsDetails& details) {
    return details.is_response ? "DNS Response" : "DNS Query";
}

struct SelectedFlowPayloadCachingPlan {
    bool suppress_payload {false};
    bool payload_cached {false};
    std::size_t cached_payload_length {0U};
    bool requires_payload_read {false};
};

SelectedFlowPayloadCachingPlan plan_selected_flow_payload_caching(
    const session_detail::TransientPacketDerivedMetadata& metadata
) {
    const bool fragmented = metadata.is_ip_fragmented.value_or(false);
    const auto expected_payload_length = metadata.captured_transport_payload_length.has_value()
        ? std::optional<std::size_t> {static_cast<std::size_t>(*metadata.captured_transport_payload_length)}
        : std::nullopt;

    if (fragmented) {
        return SelectedFlowPayloadCachingPlan {
            .suppress_payload = true,
            .payload_cached = true,
            .cached_payload_length = 0U,
            .requires_payload_read = false,
        };
    }

    if (expected_payload_length.has_value() && *expected_payload_length == 0U) {
        return SelectedFlowPayloadCachingPlan {
            .suppress_payload = false,
            .payload_cached = true,
            .cached_payload_length = 0U,
            .requires_payload_read = false,
        };
    }

    return SelectedFlowPayloadCachingPlan {
        .suppress_payload = false,
        .payload_cached = false,
        .cached_payload_length = expected_payload_length.value_or(0U),
        .requires_payload_read = true,
    };
}

void finalize_selected_flow_payload_caching_plan(
    SelectedFlowPayloadCachingPlan& plan,
    const session_detail::TransientPacketDerivedMetadata& metadata,
    const std::vector<std::uint8_t>& payload_bytes
) {
    if (plan.suppress_payload || !plan.requires_payload_read) {
        return;
    }

    const auto expected_payload_length = metadata.captured_transport_payload_length.has_value()
        ? std::optional<std::size_t> {static_cast<std::size_t>(*metadata.captured_transport_payload_length)}
        : std::nullopt;
    if (expected_payload_length.has_value()) {
        plan.cached_payload_length = *expected_payload_length;
        plan.payload_cached = !payload_bytes.empty() && payload_bytes.size() == *expected_payload_length;
        return;
    }

    if (!payload_bytes.empty()) {
        plan.payload_cached = true;
        plan.cached_payload_length = payload_bytes.size();
    }
}

bool is_dns_stream_hint(const FlowProtocolHint hint) noexcept {
    return hint == FlowProtocolHint::dns || hint == FlowProtocolHint::mdns;
}

bool is_meaningful_dns_name(const std::string_view name) noexcept {
    return !name.empty() && name != ".";
}

DnsStreamItemSemanticKind dns_stream_semantic_kind(
    const DnsMessage& message,
    const FlowProtocolHint hint
) noexcept {
    if (hint == FlowProtocolHint::mdns) {
        return message.is_response
            ? DnsStreamItemSemanticKind::mdns_response
            : DnsStreamItemSemanticKind::mdns_query;
    }
    return message.is_response
        ? DnsStreamItemSemanticKind::dns_response
        : DnsStreamItemSemanticKind::dns_query;
}

std::string dns_stream_base_label(const DnsStreamItemSemanticKind semantic_kind) {
    switch (semantic_kind) {
    case DnsStreamItemSemanticKind::dns_query:
        return "DNS Query";
    case DnsStreamItemSemanticKind::dns_response:
        return "DNS Response";
    case DnsStreamItemSemanticKind::mdns_query:
        return "mDNS Query";
    case DnsStreamItemSemanticKind::mdns_response:
        return "mDNS Response";
    case DnsStreamItemSemanticKind::none:
    default:
        return "DNS";
    }
}

std::optional<std::string> dns_primary_name_from_message(const DnsMessage& message) {
    if (!message.questions.empty() && is_meaningful_dns_name(message.questions[0].name)) {
        return message.questions[0].name;
    }

    for (const auto* section : {&message.answers, &message.authorities, &message.additionals}) {
        const auto ptr_it = std::find_if(section->begin(), section->end(), [](const DnsResourceRecord& record) {
            return record.type == 12U && is_meaningful_dns_name(record.name);
        });
        if (ptr_it != section->end()) {
            return ptr_it->name;
        }
    }

    for (const auto* section : {&message.answers, &message.authorities, &message.additionals}) {
        const auto rr_it = std::find_if(section->begin(), section->end(), [](const DnsResourceRecord& record) {
            return is_meaningful_dns_name(record.name);
        });
        if (rr_it != section->end()) {
            return rr_it->name;
        }
    }

    return std::nullopt;
}

std::optional<std::uint16_t> dns_primary_type_from_message(const DnsMessage& message) {
    if (!message.questions.empty()) {
        return message.questions[0].type;
    }
    if (!message.answers.empty()) {
        return message.answers[0].type;
    }
    if (!message.authorities.empty()) {
        return message.authorities[0].type;
    }
    if (!message.additionals.empty()) {
        return message.additionals[0].type;
    }
    return std::nullopt;
}

std::string build_dns_stream_label(const DnsStreamItemSummaryDetails& summary) {
    std::string label = dns_stream_base_label(summary.semantic_kind);
    if (summary.primary_type.has_value()) {
        label += std::string {kCompactLabelSeparator} +
            session_detail::format_dns_type_compact_text(*summary.primary_type);
    }
    if (!summary.primary_name.empty()) {
        label += std::string {kCompactLabelSeparator} + summary.primary_name;
    }
    if (summary.compact_answer_count.has_value()) {
        label += std::string {kCompactLabelSeparator} + std::to_string(*summary.compact_answer_count) +
            (*summary.compact_answer_count == 1U ? " answer" : " answers");
    }
    return label;
}

std::optional<DnsStreamItemSummaryDetails> make_dns_stream_summary_from_packet_details(
    const PacketDetails& details,
    const FlowProtocolHint flow_hint
) {
    if (!is_dns_stream_hint(flow_hint) ||
        !details.dns_message.has_value() ||
        details.dns_message->status == DnsInspectionStatus::not_enough_header) {
        return std::nullopt;
    }

    DnsStreamItemSummaryDetails summary {
        .semantic_kind = dns_stream_semantic_kind(*details.dns_message, flow_hint),
        .message = *details.dns_message,
        .primary_name = dns_primary_name_from_message(*details.dns_message).value_or(std::string {}),
        .primary_type = dns_primary_type_from_message(*details.dns_message),
    };

    if (details.dns_message->is_response &&
        details.dns_message->status == DnsInspectionStatus::complete &&
        !details.dns_message->answers.empty()) {
        summary.compact_answer_count = static_cast<std::uint16_t>(details.dns_message->answers.size());
    }

    return summary;
}

struct PacketLocalStreamClassification {
    std::string label {};
    std::optional<HttpStreamItemSummaryDetails> http_summary {};
    std::optional<DnsStreamItemSummaryDetails> dns_summary {};
    std::optional<DhcpStreamItemSummaryDetails> dhcp_summary {};
};

PacketLocalStreamClassification classify_packet_local_stream_item(
    const PacketDetails& details,
    const ProtocolId protocol,
    const FlowProtocolHint flow_hint,
    const std::span<const std::uint8_t> transport_payload
) {
    if (protocol == ProtocolId::tcp && details.has_http) {
        const auto http_summary = make_http_stream_summary_from_packet_details(details.http);
        if (http_summary.has_value()) {
            return PacketLocalStreamClassification {
                .label = session_detail::http_stream_label_from_summary(*http_summary),
                .http_summary = http_summary,
            };
        }
    }

    if (protocol == ProtocolId::udp) {
        if (details.has_udp) {
            auto dhcp_message = inspect_supported_dhcp_message(
                transport_payload,
                DhcpRecognitionContext {
                    .src_port = details.udp.src_port,
                    .dst_port = details.udp.dst_port,
                }
            );
            if (dhcp_message.has_value()) {
                DhcpStreamItemSummaryDetails dhcp_summary {
                    .message = std::move(*dhcp_message),
                };
                return PacketLocalStreamClassification {
                    .label = build_dhcp_stream_label(dhcp_summary.message),
                    .dhcp_summary = std::move(dhcp_summary),
                };
            }
        }

        if (const auto dns_summary = make_dns_stream_summary_from_packet_details(details, flow_hint);
            dns_summary.has_value()) {
            return PacketLocalStreamClassification {
                .label = build_dns_stream_label(*dns_summary),
                .dns_summary = dns_summary,
            };
        }
        if (details.has_dns && flow_hint == FlowProtocolHint::dns) {
            return PacketLocalStreamClassification {
                .label = dns_stream_label(details.dns),
            };
        }
    }

    return PacketLocalStreamClassification {
        .label = fallback_stream_label(protocol),
    };
}

StreamItemRow make_stream_item_row(
    const std::uint64_t stream_item_index,
    const std::string_view direction_text,
    const std::string& label,
    const std::size_t byte_count,
    const std::vector<std::uint64_t>& packet_indices,
    const std::string& summary_text = {},
    const std::vector<std::uint8_t>& summary_payload_bytes = {},
    const bool has_constricted_contribution = false,
    const std::vector<std::string>& constricted_contribution_notes = {},
    const std::vector<std::string>& constricted_packet_notes = {},
    const TlsStreamItemSemanticKind tls_semantic_kind = TlsStreamItemSemanticKind::none,
    const std::vector<TlsRecordModel>& tls_summary_records = {},
    const TlsInspectionParserContext tls_initial_parser_context = {},
    const TlsInspectionParserContext tls_final_parser_context = {},
    const std::optional<session_detail::QuicStreamItemPresentation>& quic_stream_presentation = {}
) {
    return StreamItemRow {
        .stream_item_index = stream_item_index,
        .direction_text = std::string {direction_text},
        .label = label,
        .byte_count = static_cast<std::uint32_t>(byte_count),
        .packet_count = static_cast<std::uint32_t>(packet_indices.size()),
        .packet_indices = packet_indices,
        .has_constricted_contribution = has_constricted_contribution,
        .constricted_contribution_notes = constricted_contribution_notes,
        .constricted_packet_notes = constricted_packet_notes,
        .summary_text = summary_text,
        .summary_payload_bytes = summary_payload_bytes,
        .tls_semantic_kind = tls_semantic_kind,
        .tls_summary_records = tls_summary_records,
        .tls_initial_parser_context = tls_initial_parser_context,
        .tls_final_parser_context = tls_final_parser_context,
        .quic_stream_presentation = quic_stream_presentation,
    };
}

StreamItemRow make_stream_item_row(
    const std::uint64_t stream_item_index,
    const std::string_view direction_text,
    const std::string& label,
    const std::size_t byte_count,
    const PacketRef& packet,
    const std::string& summary_text = {},
    const std::vector<std::uint8_t>& summary_payload_bytes = {},
    const bool has_constricted_contribution = false,
    const std::vector<std::string>& constricted_contribution_notes = {},
    const std::vector<std::string>& constricted_packet_notes = {},
    const TlsStreamItemSemanticKind tls_semantic_kind = TlsStreamItemSemanticKind::none,
    const std::vector<TlsRecordModel>& tls_summary_records = {},
    const TlsInspectionParserContext tls_initial_parser_context = {},
    const TlsInspectionParserContext tls_final_parser_context = {},
    const std::optional<session_detail::QuicStreamItemPresentation>& quic_stream_presentation = {}
) {
    return make_stream_item_row(
        stream_item_index,
        direction_text,
        label,
        byte_count,
        std::vector<std::uint64_t> {packet.packet_index},
        summary_text,
        summary_payload_bytes,
        has_constricted_contribution,
        constricted_contribution_notes,
        constricted_packet_notes,
        tls_semantic_kind,
        tls_summary_records,
        tls_initial_parser_context,
        tls_final_parser_context,
        quic_stream_presentation
    );
}

struct BuiltStreamRow {
    StreamItemRow row {};
    StreamMaterializationStability stability {StreamMaterializationStability::stable};
};

bool append_tls_stream_items(
    std::vector<BuiltStreamRow>& rows,
    const StreamPacketCandidate& candidate,
    std::span<const std::uint8_t> payload_bytes
) {
    const auto presentation = build_tls_stream_items_for_packet(candidate.packet.packet_index, payload_bytes);
    if (!presentation.handled) {
        return false;
    }

    for (const auto& item : presentation.items) {
        auto row = make_stream_item_row(
            0U,
            candidate.direction_text,
            item.label,
            item.byte_count,
            item.packet_indices,
            {},
            item.summary_payload_bytes,
            item.has_constricted_contribution,
            item.constricted_contribution_notes,
            item.constricted_packet_notes,
            item.semantic_kind,
            item.summary_records,
            item.initial_parser_context,
            item.final_parser_context
        );
        row.materialization_stability = item.stability;
        row.semantic_family = StreamItemSemanticFamily::tls;
        rows.push_back(BuiltStreamRow {
            .row = std::move(row),
            .stability = item.stability,
        });
    }

    return true;
}

struct DirectionalStreamPolicy {
    bool used_reassembly {false};
    bool explicit_gap_item_emitted {false};
    std::uint64_t first_gap_packet_index {0};
    std::string fallback_label {};
    StreamItemSemanticFamily fallback_family {StreamItemSemanticFamily::generic};
    std::set<std::uint64_t> covered_packet_indices {};
};

enum class ProtocolAwareStreamMode : std::uint8_t {
    none = 0,
    tls,
    http,
};

struct ProtocolAwareStreamCursor {
    ProtocolAwareStreamMode mode {ProtocolAwareStreamMode::none};
    std::string_view direction_text {};
    Direction direction {Direction::a_to_b};
    std::span<const PacketRef> direction_packets {};
    std::size_t next_skip_count {0U};
    DirectionalStreamPolicy policy {};
    std::optional<BuiltStreamRow> current_row {};
    bool exhausted {true};
};

struct RetainedTlsDirectionPacket {
    PacketRef packet {};
    std::uint64_t flow_packet_number {0U};
};

struct RetainedTlsDirectionCursor {
    std::string_view direction_text {};
    Direction direction {Direction::a_to_b};
    std::span<const RetainedTlsDirectionPacket> packets {};
    session_detail::TlsStreamScannerState scanner_state {};
    std::size_t next_packet_offset {0U};
    std::size_t supplied_packet_count {0U};
    std::optional<session_detail::TlsStreamRetainedDirectionCandidate> current_candidate {};
    bool terminal {false};
};

struct RetainedTlsBuildResult {
    std::vector<BuiltStreamRow> rows {};
    session_detail::TlsStreamRetainedFrontier frontier {};
    std::size_t committed_stable_row_count {0U};
    std::size_t provisional_suffix_begin_index {0U};
};

BuiltStreamRow make_stream_item_row_from_tls_scanned_row(
    const std::string_view direction_text,
    const session_detail::TlsScannedStreamRow& row,
    const StreamMaterializationStability stability
) {
    auto stream_row = make_stream_item_row(
        0U,
        direction_text,
        row.item.label,
        row.item.byte_count,
        row.item.packet_indices,
        {},
        row.item.summary_payload_bytes,
        row.item.has_constricted_contribution,
        row.item.constricted_contribution_notes,
        row.item.constricted_packet_notes,
        row.item.semantic_kind,
        row.item.summary_records,
        row.item.initial_parser_context,
        row.item.final_parser_context
    );
    stream_row.materialization_stability = stability;
    stream_row.semantic_family = StreamItemSemanticFamily::tls;
    return BuiltStreamRow {
        .row = std::move(stream_row),
        .stability = stability,
    };
}

session_detail::TlsStreamRetainedDirectionFrontier make_tls_direction_frontier(
    const RetainedTlsDirectionCursor& cursor
) {
    return session_detail::TlsStreamRetainedDirectionFrontier {
        .direction = cursor.direction,
        .scanner_state = cursor.scanner_state,
        .next_packet_offset = cursor.next_packet_offset,
        .supplied_packet_count = cursor.supplied_packet_count,
        .current_candidate =
            cursor.current_candidate.has_value() &&
                cursor.current_candidate->stability == StreamMaterializationStability::stable
            ? cursor.current_candidate
            : std::optional<session_detail::TlsStreamRetainedDirectionCandidate> {},
        .terminal = cursor.terminal,
    };
}

session_detail::TlsStreamRetainedFrontier make_tls_retained_frontier(
    const RetainedTlsDirectionCursor& cursor_a,
    const RetainedTlsDirectionCursor& cursor_b
) {
    return session_detail::TlsStreamRetainedFrontier {
        .eligible = true,
        .direction_a = make_tls_direction_frontier(cursor_a),
        .direction_b = make_tls_direction_frontier(cursor_b),
    };
}

std::uint64_t first_stream_packet_index(const StreamItemRow& row) {
    return row.packet_indices.empty() ? std::numeric_limits<std::uint64_t>::max() : row.packet_indices.front();
}

std::uint64_t first_stream_packet_index(const BuiltStreamRow& row) {
    return first_stream_packet_index(row.row);
}

void merge_directional_policy(
    DirectionalStreamPolicy& policy,
    const session_detail::TlsDirectionalStreamPresentation& presentation
) {
    policy.used_reassembly = policy.used_reassembly || presentation.used_reassembly;
    policy.explicit_gap_item_emitted = policy.explicit_gap_item_emitted || presentation.explicit_gap_item_emitted;
    if (policy.first_gap_packet_index == 0U) {
        policy.first_gap_packet_index = presentation.first_gap_packet_index;
    }
    if (policy.fallback_label.empty()) {
        policy.fallback_label = presentation.fallback_label;
    }
    if (policy.fallback_family == StreamItemSemanticFamily::generic) {
        policy.fallback_family = StreamItemSemanticFamily::tls;
    }
    policy.covered_packet_indices.insert(
        presentation.covered_packet_indices.begin(),
        presentation.covered_packet_indices.end()
    );
}

void refresh_tls_summary_records_with_context(StreamItemRow& row) {
    if (row.tls_semantic_kind == TlsStreamItemSemanticKind::none ||
        row.summary_payload_bytes.empty() ||
        row.tls_summary_records.empty()) {
        return;
    }

    TlsInspectionParser parser {};
    const auto payload_span = std::span<const std::uint8_t>(
        row.summary_payload_bytes.data(),
        row.summary_payload_bytes.size()
    );
    auto inspection = parser.inspect(payload_span, row.tls_initial_parser_context);
    row.tls_summary_records = std::move(inspection.records);
    row.tls_final_parser_context = inspection.final_context;
}

void propagate_tls_negotiated_context(std::vector<BuiltStreamRow>& rows) {
    std::optional<std::uint16_t> negotiated_cipher_suite {};
    std::optional<std::uint16_t> negotiated_version {};

    for (auto& built_row : rows) {
        auto& row = built_row.row;
        if (row.tls_semantic_kind == TlsStreamItemSemanticKind::none) {
            continue;
        }

        bool parser_context_changed = false;
        if (!row.tls_initial_parser_context.negotiated_cipher_suite.has_value()) {
            row.tls_initial_parser_context.negotiated_cipher_suite = negotiated_cipher_suite;
            parser_context_changed = negotiated_cipher_suite.has_value();
        }
        if (!row.tls_initial_parser_context.negotiated_version.has_value()) {
            row.tls_initial_parser_context.negotiated_version = negotiated_version;
            parser_context_changed = parser_context_changed || negotiated_version.has_value();
        }
        if (parser_context_changed) {
            refresh_tls_summary_records_with_context(row);
        }
        if (!row.tls_final_parser_context.negotiated_cipher_suite.has_value()) {
            row.tls_final_parser_context.negotiated_cipher_suite = row.tls_initial_parser_context.negotiated_cipher_suite;
        }
        if (!row.tls_final_parser_context.negotiated_version.has_value()) {
            row.tls_final_parser_context.negotiated_version = row.tls_initial_parser_context.negotiated_version;
        }

        if (row.tls_final_parser_context.negotiated_cipher_suite.has_value()) {
            negotiated_cipher_suite = row.tls_final_parser_context.negotiated_cipher_suite;
        } else if (row.tls_initial_parser_context.negotiated_cipher_suite.has_value()) {
            negotiated_cipher_suite = row.tls_initial_parser_context.negotiated_cipher_suite;
        }

        if (row.tls_final_parser_context.negotiated_version.has_value()) {
            negotiated_version = row.tls_final_parser_context.negotiated_version;
        } else if (row.tls_initial_parser_context.negotiated_version.has_value()) {
            negotiated_version = row.tls_initial_parser_context.negotiated_version;
        }
    }
}

void merge_directional_policy(
    DirectionalStreamPolicy& policy,
    const session_detail::HttpDirectionalStreamPresentation& presentation
) {
    policy.used_reassembly = policy.used_reassembly || presentation.used_reassembly;
    policy.explicit_gap_item_emitted = policy.explicit_gap_item_emitted || presentation.explicit_gap_item_emitted;
    if (policy.first_gap_packet_index == 0U) {
        policy.first_gap_packet_index = presentation.first_gap_packet_index;
    }
    if (policy.fallback_label.empty()) {
        policy.fallback_label = presentation.fallback_label;
    }
    if (policy.fallback_family == StreamItemSemanticFamily::generic) {
        policy.fallback_family = StreamItemSemanticFamily::http;
    }
    policy.covered_packet_indices.insert(
        presentation.covered_packet_indices.begin(),
        presentation.covered_packet_indices.end()
    );
}

BuiltStreamRow make_stream_item_row_from_tls_presentation(
    const std::string_view direction_text,
    const session_detail::TlsStreamPresentationItem& item
) {
    auto row = make_stream_item_row(
        0U,
        direction_text,
        item.label,
        item.byte_count,
        item.packet_indices,
        {},
        item.summary_payload_bytes,
        item.has_constricted_contribution,
        item.constricted_contribution_notes,
        item.constricted_packet_notes,
        item.semantic_kind,
        item.summary_records,
        item.initial_parser_context,
        item.final_parser_context
    );
    row.materialization_stability = item.stability;
    row.semantic_family = StreamItemSemanticFamily::tls;
    return BuiltStreamRow {
        .row = std::move(row),
        .stability = item.stability,
    };
}

BuiltStreamRow make_stream_item_row_from_http_presentation(
    const std::string_view direction_text,
    const session_detail::HttpStreamPresentationItem& item
) {
    auto row = make_stream_item_row(
        0U,
        direction_text,
        item.label,
        item.byte_count,
        item.packet_indices,
        {},
        {}
    );
    row.materialization_stability = item.stability;
    row.semantic_family = StreamItemSemanticFamily::http;
    row.http_summary = item.summary;
    row.http_byte_owner = item.byte_owner;
    return BuiltStreamRow {
        .row = std::move(row),
        .stability = item.stability,
    };
}

void advance_protocol_aware_stream_cursor(
    ProtocolAwareStreamCursor& cursor,
    const CaptureSession& session,
    const std::size_t flow_index
) {
    cursor.current_row.reset();
    if (cursor.exhausted || cursor.mode == ProtocolAwareStreamMode::none) {
        cursor.exhausted = true;
        return;
    }

    if (cursor.mode == ProtocolAwareStreamMode::tls) {
        auto presentation = session_detail::build_tls_stream_items_from_reassembly_bounded(
            session,
            flow_index,
            cursor.direction,
            cursor.direction_packets,
            cursor.next_skip_count,
            1U
        );
        merge_directional_policy(cursor.policy, presentation);
        if (presentation.items.empty()) {
            cursor.exhausted = true;
            return;
        }
        cursor.current_row = make_stream_item_row_from_tls_presentation(cursor.direction_text, presentation.items.front());
        ++cursor.next_skip_count;
        cursor.exhausted = false;
        return;
    }

    auto presentation = session_detail::build_http_stream_items_from_reassembly_bounded(
        session,
        flow_index,
        cursor.direction,
        cursor.direction_packets,
        cursor.next_skip_count,
        1U
    );
    merge_directional_policy(cursor.policy, presentation);
    if (presentation.items.empty()) {
        cursor.exhausted = true;
        return;
    }
    cursor.current_row = make_stream_item_row_from_http_presentation(cursor.direction_text, presentation.items.front());
    ++cursor.next_skip_count;
    cursor.exhausted = false;
}

DirectionalStreamPolicy append_http_stream_items_from_reassembly(
    std::vector<BuiltStreamRow>& rows,
    const CaptureSession& session,
    const std::size_t flow_index,
    const std::string_view direction_text,
    const Direction direction,
    const std::span<const PacketRef> direction_packets
) {
    DirectionalStreamPolicy policy {};
    const auto presentation = build_http_stream_items_from_reassembly(session, flow_index, direction, direction_packets);
    for (const auto& item : presentation.items) {
        rows.push_back(make_stream_item_row_from_http_presentation(direction_text, item));
    }
    policy.used_reassembly = presentation.used_reassembly;
    policy.explicit_gap_item_emitted = presentation.explicit_gap_item_emitted;
    policy.first_gap_packet_index = presentation.first_gap_packet_index;
    policy.fallback_label = presentation.fallback_label;
    policy.covered_packet_indices = presentation.covered_packet_indices;
    return policy;
}

DirectionalStreamPolicy append_tls_stream_items_from_reassembly(
    std::vector<BuiltStreamRow>& rows,
    const CaptureSession& session,
    const std::size_t flow_index,
    const std::string_view direction_text,
    const Direction direction,
    std::span<const PacketRef> direction_packets
) {
    DirectionalStreamPolicy policy {};
    const auto presentation = build_tls_stream_items_from_reassembly(session, flow_index, direction, direction_packets);
    for (const auto& item : presentation.items) {
        rows.push_back(make_stream_item_row_from_tls_presentation(direction_text, item));
    }

    policy.used_reassembly = presentation.used_reassembly;
    policy.explicit_gap_item_emitted = presentation.explicit_gap_item_emitted;
    policy.first_gap_packet_index = presentation.first_gap_packet_index;
    policy.fallback_label = presentation.fallback_label;
    policy.covered_packet_indices = presentation.covered_packet_indices;

    return policy;
}

std::optional<PacketRef> find_packet_in_connection(const ConnectionV4& connection, std::uint64_t packet_index) {
    for (const auto& packet : connection.flow_a.packets) {
        if (packet.packet_index == packet_index) {
            return packet;
        }
    }

    for (const auto& packet : connection.flow_b.packets) {
        if (packet.packet_index == packet_index) {
            return packet;
        }
    }

    return std::nullopt;
}

std::optional<PacketRef> find_packet_in_connection(const ConnectionV6& connection, std::uint64_t packet_index) {
    for (const auto& packet : connection.flow_a.packets) {
        if (packet.packet_index == packet_index) {
            return packet;
        }
    }

    for (const auto& packet : connection.flow_b.packets) {
        if (packet.packet_index == packet_index) {
            return packet;
        }
    }

    return std::nullopt;
}

template <typename Connection>
std::size_t connection_packet_count(const Connection& connection) noexcept {
    return connection.flow_a.packets.size() + connection.flow_b.packets.size();
}

session_detail::ResidentSelectedFlowPacketAccessSource make_selected_flow_packet_access_source(
    const ListedConnectionRef& connection
) {
    return connection.family == FlowAddressFamily::ipv4
        ? session_detail::ResidentSelectedFlowPacketAccessSource(*connection.ipv4)
        : session_detail::ResidentSelectedFlowPacketAccessSource(*connection.ipv6);
}

bool connection_contains_packet_index(
    const ListedConnectionRef& connection,
    const std::uint64_t packet_index
) {
    const auto source = make_selected_flow_packet_access_source(connection);
    const auto lookup = session_detail::selected_flow_packet_context_for_packet_index(source, packet_index);
    return lookup.packet.has_value();
}

std::optional<std::size_t> find_quic_flow_index_for_packet(
    const std::vector<ListedConnectionRef>& connections,
    const AnalysisSettings& analysis_settings,
    const std::uint64_t packet_index
) {
    for (std::size_t flow_index = 0U; flow_index < connections.size(); ++flow_index) {
        if (effective_protocol_hint(connections[flow_index], analysis_settings) != FlowProtocolHint::quic) {
            continue;
        }

        if (connection_contains_packet_index(connections[flow_index], packet_index)) {
            return flow_index;
        }
    }

    return std::nullopt;
}

std::optional<FlowDirectionalKey> directional_flow_key(
    const session_detail::CanonicalFlowMetadata& flow,
    const Direction direction
) {
    const bool has_direction = direction == Direction::a_to_b ? flow.has_flow_a : flow.has_flow_b;
    if (!has_direction) {
        return std::nullopt;
    }

    if (flow.family == FlowAddressFamily::ipv4) {
        const auto* endpoint_a = std::get_if<EndpointKeyV4>(&flow.endpoint_a);
        const auto* endpoint_b = std::get_if<EndpointKeyV4>(&flow.endpoint_b);
        if (endpoint_a == nullptr || endpoint_b == nullptr) {
            return std::nullopt;
        }
        const auto& source = direction == Direction::a_to_b ? *endpoint_a : *endpoint_b;
        const auto& destination = direction == Direction::a_to_b ? *endpoint_b : *endpoint_a;
        return FlowDirectionalKey {FlowKeyV4 {
            .src_addr = source.addr,
            .dst_addr = destination.addr,
            .src_port = source.port,
            .dst_port = destination.port,
            .protocol = flow.protocol,
            .protocol_path_id = flow.protocol_path_id,
            .non_terminal_ip_context_id = flow.non_terminal_ip_context_id,
        }};
    }

    const auto* endpoint_a = std::get_if<EndpointKeyV6>(&flow.endpoint_a);
    const auto* endpoint_b = std::get_if<EndpointKeyV6>(&flow.endpoint_b);
    if (endpoint_a == nullptr || endpoint_b == nullptr) {
        return std::nullopt;
    }
    const auto& source = direction == Direction::a_to_b ? *endpoint_a : *endpoint_b;
    const auto& destination = direction == Direction::a_to_b ? *endpoint_b : *endpoint_a;
    return FlowDirectionalKey {FlowKeyV6 {
        .src_addr = source.addr,
        .dst_addr = destination.addr,
        .src_port = source.port,
        .dst_port = destination.port,
        .protocol = flow.protocol,
        .protocol_path_id = flow.protocol_path_id,
        .non_terminal_ip_context_id = flow.non_terminal_ip_context_id,
    }};
}

std::uint16_t directional_key_src_port(const FlowDirectionalKey& key) noexcept {
    return std::visit([](const auto& typed_key) noexcept {
        return typed_key.src_port;
    }, key);
}

std::uint16_t directional_key_dst_port(const FlowDirectionalKey& key) noexcept {
    return std::visit([](const auto& typed_key) noexcept {
        return typed_key.dst_port;
    }, key);
}

bool directional_key_uses_port(const FlowDirectionalKey& key, const std::uint16_t port) noexcept {
    return directional_key_src_port(key) == port || directional_key_dst_port(key) == port;
}

std::optional<Direction> likely_quic_client_initial_direction(
    const session_detail::CanonicalFlowMetadata& flow
) noexcept {
    constexpr std::uint16_t kQuicServerPort = 443U;

    const auto try_direction = [kQuicServerPort](
        const std::optional<FlowDirectionalKey>& flow_key,
        const Direction direction
    )
        -> std::optional<Direction> {
        if (!flow_key.has_value()) {
            return std::nullopt;
        }

        return directional_key_src_port(*flow_key) != kQuicServerPort &&
                directional_key_dst_port(*flow_key) == kQuicServerPort
            ? std::optional<Direction> {direction}
            : std::nullopt;
    };

    if (const auto direction = try_direction(directional_flow_key(flow, Direction::a_to_b), Direction::a_to_b);
        direction.has_value()) {
        return direction;
    }
    return try_direction(directional_flow_key(flow, Direction::b_to_a), Direction::b_to_a);
}

std::size_t selected_flow_packet_count(const session_detail::SelectedFlowPacketAccessSource& source) noexcept {
    const auto merged_read = session_detail::read_selected_flow_merged_range(source, 0U, 0U);
    if (!merged_read) {
        return 0U;
    }

    const auto max_size_t_u64 = static_cast<std::uint64_t>((std::numeric_limits<std::size_t>::max)());
    return merged_read.total_packet_count > max_size_t_u64
        ? (std::numeric_limits<std::size_t>::max)()
        : static_cast<std::size_t>(merged_read.total_packet_count);
}

struct SelectedFlowWindowPacket {
    PacketRef packet {};
    Direction direction {Direction::a_to_b};
    std::uint64_t flow_local_packet_number {0};
};

struct SelectedFlowPacketPrefixWindow {
    std::vector<SelectedFlowWindowPacket> merged_packets {};
    std::vector<PacketRef> packets_a {};
    std::vector<PacketRef> packets_b {};
};

std::vector<SelectedFlowWindowPacket> collect_selected_flow_packet_prefix(
    const session_detail::SelectedFlowPacketAccessSource& source,
    const std::size_t max_packets_to_scan
) {
    if (max_packets_to_scan == 0U) {
        return {};
    }

    const auto merged_read = session_detail::read_selected_flow_merged_range(source, 0U, max_packets_to_scan);
    if (!merged_read) {
        return {};
    }

    std::vector<SelectedFlowWindowPacket> packets {};
    packets.reserve(merged_read.packets.size());
    for (const auto& merged_packet : merged_read.packets) {
        packets.push_back(SelectedFlowWindowPacket {
            .packet = merged_packet.packet,
            .direction = merged_packet.direction,
            .flow_local_packet_number = merged_packet.flow_local_packet_number,
        });
    }
    return packets;
}

SelectedFlowPacketPrefixWindow load_selected_flow_packet_prefix_window(
    const session_detail::SelectedFlowPacketAccessSource& source,
    const std::size_t max_packets_to_scan
) {
    SelectedFlowPacketPrefixWindow window {};
    window.merged_packets = collect_selected_flow_packet_prefix(source, max_packets_to_scan);
    window.packets_a.reserve(window.merged_packets.size());
    window.packets_b.reserve(window.merged_packets.size());
    for (const auto& packet : window.merged_packets) {
        if (packet.direction == Direction::a_to_b) {
            window.packets_a.push_back(packet.packet);
        } else {
            window.packets_b.push_back(packet.packet);
        }
    }
    return window;
}

std::optional<std::vector<PacketRef>> read_all_direction_packets(
    const session_detail::SelectedFlowPacketAccessSource& source,
    const Direction direction
) {
    const auto count = source.directional_packet_count(direction);
    if (!count) {
        return std::nullopt;
    }

    const auto read_result = source.read_direction(direction, 0U, count.packet_count);
    if (!read_result) {
        return std::nullopt;
    }

    return read_result.packet_refs;
}

template <typename FlowKey, typename PacketList>
bool append_quic_stream_items_for_packet(
    std::vector<BuiltStreamRow>& rows,
    const CaptureSession& session,
    const std::size_t flow_index,
    const FlowKey& flow_key,
    const PacketList& flow_packets,
    const PacketRef& packet,
    const std::string_view direction_text,
    std::span<const std::uint8_t> payload_span,
    const bool quic_stream_confirmed,
    std::span<const std::uint8_t> initial_secret_connection_id
) {
    // Stream-level QUIC labeling requires a confirmed QUIC flow in the scanned
    // prefix. The Client Initial DCID is optional context for Initial-specific
    // enrichment and decryption, not the confirmation signal itself.
    if (!quic_stream_confirmed) {
        return false;
    }

    const auto presentation = build_quic_stream_packet_presentation(
        session,
        flow_index,
        flow_key,
        flow_packets,
        packet,
        payload_span,
        initial_secret_connection_id
    );
    if (!presentation.handled) {
        return false;
    }

    bool emitted_any = false;
    for (const auto& item : presentation.items) {
        auto row = make_stream_item_row(
            0U,
            direction_text,
            item.label,
            item.byte_count,
            packet,
            {},
            {},
            item.has_constricted_contribution,
            item.constricted_contribution_notes,
            {},
            TlsStreamItemSemanticKind::none,
            {},
            {},
            {},
            item.structured_presentation
        );
        row.materialization_stability = StreamMaterializationStability::stable;
        row.semantic_family = StreamItemSemanticFamily::quic;
        rows.push_back(BuiltStreamRow {
            .row = std::move(row),
            .stability = StreamMaterializationStability::stable,
        });
        emitted_any = true;
    }

    return emitted_any || presentation.handled;
}

std::string join_summary_lines(const std::vector<std::string>& lines) {
    std::ostringstream out {};
    for (std::size_t index = 0; index < lines.size(); ++index) {
        if (index != 0U) {
            out << '\n';
        }
        out << lines[index];
    }
    return out.str();
}

ArpStreamItemSummaryDetails make_arp_stream_summary_details(const PacketDetails& details) {
    const auto presentation = session_detail::describe_arp_packet(details);
    return ArpStreamItemSummaryDetails {
        .title = presentation.has_value() ? presentation->title : std::string {"ARP"},
        .detail = presentation.has_value() ? presentation->detail : std::string {},
        .sender_hardware_address = session_detail::format_arp_hardware_address(std::span<const std::uint8_t>(
            details.arp.sender_hardware_address.data(),
            details.arp.sender_hardware_address.size())),
        .sender_protocol_address = session_detail::format_arp_protocol_address(
            details.arp.protocol_type,
            std::span<const std::uint8_t>(
                details.arp.sender_protocol_address.data(),
                details.arp.sender_protocol_address.size())),
        .target_hardware_address = session_detail::format_arp_hardware_address(std::span<const std::uint8_t>(
            details.arp.target_hardware_address.data(),
            details.arp.target_hardware_address.size())),
        .target_protocol_address = session_detail::format_arp_protocol_address(
            details.arp.protocol_type,
            std::span<const std::uint8_t>(
                details.arp.target_protocol_address.data(),
                details.arp.target_protocol_address.size())),
        .fixed_header_truncated = details.arp.fixed_header_truncated,
        .address_section_truncated = details.arp.address_section_truncated,
    };
}

enum class StreamPrefixPrecheckResult : std::uint8_t {
    empty = 0,
    positive = 1,
    negative = 2,
    unknown = 3,
};

struct DirectionPrefixProbe {
    std::vector<std::uint8_t> bytes {};
    std::size_t payload_packets_considered {0U};
};

std::vector<PacketRef> merge_packet_refs_by_index(
    std::span<const PacketRef> packets_a,
    std::span<const PacketRef> packets_b
);

constexpr std::size_t kTlsRecordHeaderSize = 5U;
constexpr std::size_t kStreamPrefixProbeMaxPackets = 4U;
constexpr std::size_t kStreamPrefixProbeMaxBytes = 32U;

bool looks_like_tls_record_prefix_bytes(std::span<const std::uint8_t> payload) noexcept {
    if (payload.size() < kTlsRecordHeaderSize) {
        return false;
    }

    const auto content_type = payload[0];
    if (content_type < 20U || content_type > 23U) {
        return false;
    }

    return payload[1] == 0x03U && payload[2] <= 0x04U;
}

bool looks_like_http_request_line_prefix(const std::string_view line) noexcept {
    constexpr std::array<std::string_view, 9> methods {
        "GET ", "POST ", "PUT ", "HEAD ", "OPTIONS ", "DELETE ", "PATCH ", "CONNECT ", "TRACE ",
    };

    for (const auto method : methods) {
        if (line.starts_with(method)) {
            return true;
        }
    }

    return false;
}

bool looks_like_http_response_line_prefix(const std::string_view line) noexcept {
    return line.starts_with("HTTP/1.");
}

bool looks_binary_non_http_prefix(std::span<const std::uint8_t> bytes) noexcept {
    const auto limit = std::min<std::size_t>(bytes.size(), 8U);
    for (std::size_t index = 0U; index < limit; ++index) {
        const auto value = bytes[index];
        if (value == '\r' || value == '\n' || value == '\t') {
            continue;
        }
        if (value < 0x20U || value > 0x7EU) {
            return true;
        }
    }
    return false;
}

DirectionPrefixProbe collect_direction_transport_prefix_bytes(
    const CaptureSession& session,
    const std::size_t flow_index,
    const std::span<const PacketRef> direction_packets,
    const std::size_t max_packets_to_probe = kStreamPrefixProbeMaxPackets,
    const std::size_t max_bytes_to_collect = kStreamPrefixProbeMaxBytes
) {
    DirectionPrefixProbe probe {};
    probe.bytes.reserve(max_bytes_to_collect);

    const auto packet_limit = std::min(direction_packets.size(), max_packets_to_probe);
    for (std::size_t index = 0U; index < packet_limit && probe.bytes.size() < max_bytes_to_collect; ++index) {
        const auto& packet = direction_packets[index];
        if (session.should_suppress_selected_flow_tcp_payload(flow_index, packet.packet_index)) {
            continue;
        }

        const auto trim_prefix_bytes = session.selected_flow_tcp_payload_trim_prefix_bytes(flow_index, packet.packet_index);
        const auto remaining_needed = max_bytes_to_collect - probe.bytes.size();
        auto payload_bytes = session.read_selected_flow_transport_payload_slice(
            flow_index,
            packet,
            trim_prefix_bytes,
            remaining_needed
        );
        if (payload_bytes.empty()) {
            continue;
        }

        auto payload_span = std::span<const std::uint8_t>(payload_bytes.data(), payload_bytes.size());
        const auto copy_count = std::min(max_bytes_to_collect - probe.bytes.size(), payload_span.size());
        probe.bytes.insert(probe.bytes.end(), payload_span.begin(), payload_span.begin() + static_cast<std::ptrdiff_t>(copy_count));
        ++probe.payload_packets_considered;
    }

    return probe;
}

StreamPrefixPrecheckResult sniff_http_prefix(std::span<const std::uint8_t> bytes) noexcept {
    if (bytes.empty()) {
        return StreamPrefixPrecheckResult::empty;
    }

    if (looks_like_tls_record_prefix_bytes(bytes)) {
        return StreamPrefixPrecheckResult::negative;
    }

    const auto text = std::string_view(reinterpret_cast<const char*>(bytes.data()), bytes.size());
    if (looks_like_http_request_line_prefix(text) || looks_like_http_response_line_prefix(text)) {
        return StreamPrefixPrecheckResult::positive;
    }

    if (bytes.size() < 5U) {
        return StreamPrefixPrecheckResult::unknown;
    }

    if (looks_binary_non_http_prefix(bytes)) {
        return StreamPrefixPrecheckResult::negative;
    }

    const auto leading = static_cast<unsigned char>(text.front());
    if ((leading >= 'A' && leading <= 'Z') || leading == 'H') {
        return StreamPrefixPrecheckResult::unknown;
    }

    return StreamPrefixPrecheckResult::negative;
}

StreamPrefixPrecheckResult sniff_tls_prefix(std::span<const std::uint8_t> bytes) noexcept {
    if (bytes.empty()) {
        return StreamPrefixPrecheckResult::empty;
    }

    if (looks_like_tls_record_prefix_bytes(bytes)) {
        return StreamPrefixPrecheckResult::positive;
    }

    const auto text = std::string_view(reinterpret_cast<const char*>(bytes.data()), bytes.size());
    if (looks_like_http_request_line_prefix(text) || looks_like_http_response_line_prefix(text)) {
        return StreamPrefixPrecheckResult::negative;
    }

    if (bytes.size() < kTlsRecordHeaderSize) {
        return StreamPrefixPrecheckResult::unknown;
    }

    if (looks_binary_non_http_prefix(bytes)) {
        return StreamPrefixPrecheckResult::negative;
    }

    return StreamPrefixPrecheckResult::unknown;
}

bool is_strong_tls_stream_hint(const FlowProtocolHint hint) noexcept {
    return hint == FlowProtocolHint::tls;
}

bool is_strong_http_stream_hint(const FlowProtocolHint hint) noexcept {
    return hint == FlowProtocolHint::http;
}

template <typename Connection>
std::size_t connection_packet_count(const Connection& connection) noexcept;

std::optional<session_detail::TlsStreamScannerContribution> make_retained_tls_contribution(
    const CaptureSession& session,
    const std::size_t flow_index,
    const RetainedTlsDirectionPacket& packet_entry,
    bool& invalid
) {
    invalid = false;
    const auto& packet = packet_entry.packet;
    const auto metadata = session_detail::derive_transient_packet_metadata(session, packet);
    if (metadata.captured_transport_payload_length.value_or(0U) == 0U) {
        return std::nullopt;
    }

    if (session.should_suppress_selected_flow_tcp_payload(flow_index, packet.packet_index) ||
        session.selected_flow_tcp_payload_trim_prefix_bytes(flow_index, packet.packet_index) != 0U ||
        packet.captured_length != packet.original_length) {
        invalid = true;
        return std::nullopt;
    }

    auto payload_bytes = session.read_selected_flow_transport_payload(flow_index, packet);
    if (payload_bytes.empty()) {
        invalid = true;
        return std::nullopt;
    }

    const auto original_payload_length = metadata.original_transport_payload_length.value_or(
        static_cast<std::uint32_t>(payload_bytes.size())
    );

    return session_detail::TlsStreamScannerContribution {
        .packet_index = packet.packet_index,
        .flow_packet_index = packet_entry.flow_packet_number,
        .captured_bytes = std::move(payload_bytes),
        .original_byte_count = original_payload_length,
        .packet_captured_length = packet.captured_length,
        .packet_original_length = packet.original_length,
    };
}

bool advance_retained_tls_direction_cursor(
    RetainedTlsDirectionCursor& cursor,
    const CaptureSession& session,
    const std::size_t flow_index
) {
    cursor.current_candidate.reset();
    while (!cursor.current_candidate.has_value() && !cursor.terminal) {
        if (cursor.next_packet_offset >= cursor.packets.size()) {
            const auto output = session_detail::consume_tls_stream_scanner(
                cursor.scanner_state,
                std::span<const session_detail::TlsStreamScannerContribution> {},
                1U,
                session_detail::TlsStreamScannerFinishMode::window_end
            );
            if (!output.stable_rows.empty()) {
                cursor.current_candidate = session_detail::TlsStreamRetainedDirectionCandidate {
                    .row = output.stable_rows.front(),
                    .stability = output.stable_rows.front().item.stability,
                };
            } else if (output.provisional_row.has_value()) {
                cursor.current_candidate = session_detail::TlsStreamRetainedDirectionCandidate {
                    .row = *output.provisional_row,
                    .stability = output.provisional_row->item.stability,
                };
            } else {
                cursor.terminal = true;
            }
            if (!cursor.current_candidate.has_value()) {
                cursor.terminal = true;
            }
            return true;
        }

        const auto& packet_entry = cursor.packets[cursor.next_packet_offset];
        ++cursor.next_packet_offset;
        cursor.supplied_packet_count = cursor.next_packet_offset;

        bool invalid_contribution = false;
        const auto contribution = make_retained_tls_contribution(session, flow_index, packet_entry, invalid_contribution);
        if (invalid_contribution) {
            return false;
        }
        if (!contribution.has_value()) {
            continue;
        }

        const auto output = session_detail::consume_tls_stream_scanner(
            cursor.scanner_state,
            std::array<session_detail::TlsStreamScannerContribution, 1U> {*contribution},
            1U,
            session_detail::TlsStreamScannerFinishMode::none
        );
        if (!output.stable_rows.empty()) {
            cursor.current_candidate = session_detail::TlsStreamRetainedDirectionCandidate {
                .row = output.stable_rows.front(),
                .stability = output.stable_rows.front().item.stability,
            };
        }
    }

    return true;
}

bool retained_tls_cursor_has_visible_payload(
    const CaptureSession& session,
    const std::size_t flow_index,
    const std::span<const PacketRef> direction_packets
) {
    for (const auto& packet : direction_packets) {
        const auto metadata = session_detail::derive_transient_packet_metadata(session, packet);
        if (metadata.captured_transport_payload_length.value_or(0U) == 0U) {
            continue;
        }
        if (session.should_suppress_selected_flow_tcp_payload(flow_index, packet.packet_index) ||
            session.selected_flow_tcp_payload_trim_prefix_bytes(flow_index, packet.packet_index) != 0U) {
            return false;
        }
        return true;
    }
    return false;
}

bool retained_tls_cursor_eligible_for_direction(
    const CaptureSession& session,
    const std::size_t flow_index,
    const Direction direction,
    const std::span<const PacketRef> direction_packets,
    const FlowProtocolHint effective_hint
) {
    if (direction_packets.empty()) {
        return true;
    }

    if (session.selected_flow_tcp_direction_first_gap_packet_index(flow_index, direction).has_value()) {
        return false;
    }

    const auto probe = collect_direction_transport_prefix_bytes(session, flow_index, direction_packets);
    if (probe.payload_packets_considered == 0U) {
        return false;
    }

    const auto tls_result = sniff_tls_prefix(probe.bytes);
    const auto http_result = sniff_http_prefix(probe.bytes);
    const auto should_run_http = [&](const StreamPrefixPrecheckResult result) {
        if (is_strong_tls_stream_hint(effective_hint)) {
            return result == StreamPrefixPrecheckResult::positive;
        }
        if (result == StreamPrefixPrecheckResult::negative) {
            return false;
        }
        return true;
    };

    const bool tls_owned = is_strong_tls_stream_hint(effective_hint) ||
        tls_result == StreamPrefixPrecheckResult::positive;
    if (!tls_owned || should_run_http(http_result)) {
        return false;
    }

    return retained_tls_cursor_has_visible_payload(session, flow_index, direction_packets);
}

std::optional<RetainedTlsBuildResult> build_retained_tls_stream_items_bounded(
    const CaptureSession& session,
    const session_detail::CanonicalFlowMetadata& flow,
    const session_detail::SelectedFlowPacketAccessSource& packet_source,
    const std::size_t flow_index,
    const std::size_t max_packets_to_scan,
    const std::size_t target,
    const AnalysisSettings& analysis_settings,
    const session_detail::TlsStreamRetainedFrontier* retained_frontier = nullptr
) {
    if (protocol_id(flow) != ProtocolId::tcp || target == 0U) {
        return std::nullopt;
    }

    const auto total_packets = selected_flow_packet_count(packet_source);
    const auto bounded_packet_budget = std::min(total_packets, max_packets_to_scan);
    const auto bounded_prefix = load_selected_flow_packet_prefix_window(packet_source, bounded_packet_budget);
    const auto direction_packets_a =
        std::span<const PacketRef>(bounded_prefix.packets_a.data(), bounded_prefix.packets_a.size());
    const auto direction_packets_b =
        std::span<const PacketRef>(bounded_prefix.packets_b.data(), bounded_prefix.packets_b.size());
    const auto effective_hint = effective_protocol_hint(flow, analysis_settings);

    if (!retained_tls_cursor_eligible_for_direction(
            session, flow_index, Direction::a_to_b, direction_packets_a, effective_hint) ||
        !retained_tls_cursor_eligible_for_direction(
            session, flow_index, Direction::b_to_a, direction_packets_b, effective_hint)) {
        return std::nullopt;
    }

    std::vector<RetainedTlsDirectionPacket> retained_packets_a {};
    retained_packets_a.reserve(direction_packets_a.size());
    for (std::size_t index = 0U; index < direction_packets_a.size(); ++index) {
        retained_packets_a.push_back(RetainedTlsDirectionPacket {
            .packet = direction_packets_a[index],
            .flow_packet_number = static_cast<std::uint64_t>(index + 1U),
        });
    }
    std::vector<RetainedTlsDirectionPacket> retained_packets_b {};
    retained_packets_b.reserve(direction_packets_b.size());
    for (std::size_t index = 0U; index < direction_packets_b.size(); ++index) {
        retained_packets_b.push_back(RetainedTlsDirectionPacket {
            .packet = direction_packets_b[index],
            .flow_packet_number = static_cast<std::uint64_t>(index + 1U),
        });
    }
    const auto retained_span_a = std::span<const RetainedTlsDirectionPacket>(
        retained_packets_a.data(), retained_packets_a.size());
    const auto retained_span_b = std::span<const RetainedTlsDirectionPacket>(
        retained_packets_b.data(), retained_packets_b.size());

    RetainedTlsDirectionCursor cursor_a {
        .direction_text = kDirectionAToB,
        .direction = Direction::a_to_b,
        .packets = retained_span_a,
        .scanner_state = session_detail::make_tls_stream_scanner_state(Direction::a_to_b, true),
        .next_packet_offset = 0U,
        .supplied_packet_count = 0U,
        .current_candidate = std::nullopt,
        .terminal = false,
    };
    RetainedTlsDirectionCursor cursor_b {
        .direction_text = kDirectionBToA,
        .direction = Direction::b_to_a,
        .packets = retained_span_b,
        .scanner_state = session_detail::make_tls_stream_scanner_state(Direction::b_to_a, true),
        .next_packet_offset = 0U,
        .supplied_packet_count = 0U,
        .current_candidate = std::nullopt,
        .terminal = false,
    };

    if (retained_frontier != nullptr && retained_frontier->eligible) {
        cursor_a.scanner_state = retained_frontier->direction_a.scanner_state;
        cursor_a.next_packet_offset = retained_frontier->direction_a.next_packet_offset;
        cursor_a.supplied_packet_count = retained_frontier->direction_a.supplied_packet_count;
        cursor_a.current_candidate = retained_frontier->direction_a.current_candidate;
        cursor_a.terminal = retained_frontier->direction_a.terminal;
        cursor_b.scanner_state = retained_frontier->direction_b.scanner_state;
        cursor_b.next_packet_offset = retained_frontier->direction_b.next_packet_offset;
        cursor_b.supplied_packet_count = retained_frontier->direction_b.supplied_packet_count;
        cursor_b.current_candidate = retained_frontier->direction_b.current_candidate;
        cursor_b.terminal = retained_frontier->direction_b.terminal;

        if (cursor_a.next_packet_offset > cursor_a.packets.size() ||
            cursor_b.next_packet_offset > cursor_b.packets.size()) {
            return std::nullopt;
        }
    }

    if (!cursor_a.current_candidate.has_value() && !cursor_a.terminal &&
        !advance_retained_tls_direction_cursor(cursor_a, session, flow_index)) {
        return std::nullopt;
    }
    if (!cursor_b.current_candidate.has_value() && !cursor_b.terminal &&
        !advance_retained_tls_direction_cursor(cursor_b, session, flow_index)) {
        return std::nullopt;
    }

    if (!cursor_a.scanner_state.saw_tls_context && !cursor_b.scanner_state.saw_tls_context &&
        !cursor_a.current_candidate.has_value() && !cursor_b.current_candidate.has_value()) {
        return std::nullopt;
    }

    RetainedTlsBuildResult result {};
    result.rows.reserve(std::min(target, bounded_packet_budget));
    result.frontier = make_tls_retained_frontier(cursor_a, cursor_b);

    while (result.rows.size() < target &&
           (cursor_a.current_candidate.has_value() || cursor_b.current_candidate.has_value())) {
        const bool use_a = !cursor_b.current_candidate.has_value() ||
            (cursor_a.current_candidate.has_value() &&
                cursor_a.current_candidate->row.first_packet_index <=
                    cursor_b.current_candidate->row.first_packet_index);
        auto& cursor = use_a ? cursor_a : cursor_b;
        const auto candidate = *cursor.current_candidate;
        result.rows.push_back(make_stream_item_row_from_tls_scanned_row(
            cursor.direction_text,
            candidate.row,
            candidate.stability
        ));
        cursor.current_candidate.reset();
        if (candidate.stability == StreamMaterializationStability::stable) {
            if (!advance_retained_tls_direction_cursor(cursor, session, flow_index)) {
                return std::nullopt;
            }
        } else {
            cursor.terminal = true;
        }

        if (candidate.stability == StreamMaterializationStability::stable &&
            result.committed_stable_row_count + 1U == result.rows.size()) {
            result.committed_stable_row_count = result.rows.size();
            result.frontier = make_tls_retained_frontier(cursor_a, cursor_b);
        }
    }

    result.provisional_suffix_begin_index = result.committed_stable_row_count;
    for (std::size_t index = 0U; index < result.rows.size(); ++index) {
        result.rows[index].row.stream_item_index = static_cast<std::uint64_t>(index + 1U);
    }

    return result;
}

bool append_arp_stream_item_for_packet(
    std::vector<BuiltStreamRow>& rows,
    const CaptureSession& session,
    const PacketRef& packet,
    const std::string_view direction_text
) {
    const auto packet_bytes = session.read_packet_data(packet);
    if (packet_bytes.empty()) {
        return false;
    }

    PacketDetailsService details_service {};
    const auto details = details_service.decode(packet_bytes, packet);
    if (!details.has_value() || !details->has_arp) {
        return false;
    }

    const auto presentation = session_detail::describe_arp_packet(*details);
    const auto summary_lines = session_detail::build_basic_summary_lines(*details);

    PacketPayloadService payload_service {};
    const auto payload_bytes = payload_service.extract_packet_details_payload(packet_bytes, packet.data_link_type);

    auto row = make_stream_item_row(
        0U,
        direction_text,
        presentation.has_value() && !presentation->detail.empty() ? presentation->detail : std::string {"ARP"},
        payload_bytes.size(),
        packet,
        join_summary_lines(summary_lines),
        {}
    );
    row.materialization_stability = StreamMaterializationStability::stable;
    row.semantic_family = StreamItemSemanticFamily::arp;
    row.arp_summary = make_arp_stream_summary_details(*details);
    rows.push_back(BuiltStreamRow {
        .row = std::move(row),
        .stability = StreamMaterializationStability::stable,
    });
    return true;
}

void append_connection_stream_items_bounded(
    std::vector<BuiltStreamRow>& rows,
    const CaptureSession& session,
    const std::size_t flow_index,
    const session_detail::CanonicalFlowMetadata& flow,
    const std::span<const SelectedFlowWindowPacket> bounded_packets,
    const std::span<const PacketRef> bounded_direction_packets_a,
    const std::span<const PacketRef> bounded_direction_packets_b,
    const ProtocolId flow_protocol,
    const std::size_t target_count,
    const std::size_t max_packets_to_scan,
    const DirectionalStreamPolicy& direction_policy_a,
    const DirectionalStreamPolicy& direction_policy_b
) {
    constexpr std::uint16_t kQuicCandidatePort = 443U;
    const auto flow_key_a = directional_flow_key(flow, Direction::a_to_b);
    const auto flow_key_b = directional_flow_key(flow, Direction::b_to_a);
    const bool uses_quic_candidate_port = flow_protocol == ProtocolId::udp &&
        ((flow_key_a.has_value() && directional_key_uses_port(*flow_key_a, kQuicCandidatePort)) ||
            (flow_key_b.has_value() && directional_key_uses_port(*flow_key_b, kQuicCandidatePort)));
    const auto bounded_quic_packets = uses_quic_candidate_port
        ? merge_packet_refs_by_index(bounded_direction_packets_a, bounded_direction_packets_b)
        : std::vector<PacketRef> {};
    const bool quic_stream_confirmed = uses_quic_candidate_port &&
        has_confirming_quic_long_header_for_packets(
            session,
            std::span<const PacketRef>(bounded_quic_packets.data(), bounded_quic_packets.size()),
            flow_index);
    const auto quic_initial_secret_connection_id =
        quic_stream_confirmed
            ? find_quic_client_initial_connection_id_for_packets(
                session,
                std::span<const PacketRef>(bounded_quic_packets.data(), bounded_quic_packets.size()),
                flow_index)
            : std::optional<std::vector<std::uint8_t>> {};
    std::size_t scanned_packets = 0U;
    bool gap_item_emitted_a = direction_policy_a.explicit_gap_item_emitted;
    bool gap_item_emitted_b = direction_policy_b.explicit_gap_item_emitted;
    const auto connection_flow_hint = flow.protocol_hint;
    while (rows.size() < target_count &&
           scanned_packets < bounded_packets.size() &&
           scanned_packets < max_packets_to_scan) {
        const auto& bounded_packet = bounded_packets[scanned_packets++];
        const auto& packet = bounded_packet.packet;
        const bool use_a = bounded_packet.direction == Direction::a_to_b;
        const auto direction_text = use_a ? kDirectionAToB : kDirectionBToA;
        const auto direction = bounded_packet.direction;
        const auto& direction_policy = use_a ? direction_policy_a : direction_policy_b;
        auto& gap_item_emitted = use_a ? gap_item_emitted_a : gap_item_emitted_b;
        const auto bounded_direction_packets = use_a ? bounded_direction_packets_a : bounded_direction_packets_b;

        if (direction_policy.covered_packet_indices.contains(packet.packet_index)) {
            continue;
        }

        if (flow_protocol == ProtocolId::arp) {
            append_arp_stream_item_for_packet(rows, session, packet, direction_text);
            continue;
        }

        if (flow_protocol == ProtocolId::tcp && session.should_suppress_selected_flow_tcp_payload(flow_index, packet.packet_index)) {
            continue;
        }

        const auto payload_bytes = session.read_selected_flow_transport_payload(flow_index, packet);
        if (payload_bytes.empty()) {
            continue;
        }

        const auto trim_prefix_bytes = flow_protocol == ProtocolId::tcp
            ? session.selected_flow_tcp_payload_trim_prefix_bytes(flow_index, packet.packet_index)
            : 0U;
        if (trim_prefix_bytes >= payload_bytes.size()) {
            continue;
        }

        const auto candidate = StreamPacketCandidate {
            .packet = packet,
            .direction_text = direction_text,
            .protocol = flow_protocol,
        };

        const auto payload_span = std::span<const std::uint8_t>(
            payload_bytes.data() + static_cast<std::ptrdiff_t>(trim_prefix_bytes),
            payload_bytes.size() - trim_prefix_bytes
        );
        const bool trimmed_tcp_payload = flow_protocol == ProtocolId::tcp && trim_prefix_bytes > 0U;
        const auto gap_packet_index = flow_protocol == ProtocolId::tcp
            ? (direction_policy.first_gap_packet_index != 0U
                ? std::optional<std::uint64_t> {direction_policy.first_gap_packet_index}
                : session.selected_flow_tcp_direction_first_gap_packet_index(flow_index, direction))
            : std::optional<std::uint64_t> {};
        const bool direction_tainted_by_gap = gap_packet_index.has_value() && packet.packet_index >= *gap_packet_index;

        if (direction_tainted_by_gap && !gap_item_emitted) {
            const auto gap_label = direction_policy.fallback_family == StreamItemSemanticFamily::http
                ? std::string {"HTTP Gap"}
                : direction_policy.fallback_family == StreamItemSemanticFamily::tls
                    ? std::string {"TLS Gap"}
                    : std::string {"TCP Gap"};
            auto gap_row = make_stream_item_row(
                0U,
                direction_text,
                gap_label,
                0U,
                packet,
                {},
                {},
                {}
            );
            gap_row.materialization_stability = StreamMaterializationStability::stable;
            if (direction_policy.fallback_family == StreamItemSemanticFamily::http) {
                gap_row.semantic_family = StreamItemSemanticFamily::http;
                gap_row.http_summary = HttpStreamItemSummaryDetails {
                    .semantic_kind = HttpStreamItemSemanticKind::gap,
                    .diagnostic = conservative_gap_diagnostic(),
                };
            } else if (direction_policy.fallback_family == StreamItemSemanticFamily::tls) {
                gap_row.semantic_family = StreamItemSemanticFamily::tls;
                gap_row.tls_semantic_kind = TlsStreamItemSemanticKind::gap;
            } else {
                gap_row.semantic_family = StreamItemSemanticFamily::synthetic;
                gap_row.generic_summary = GenericStreamItemSummaryDetails {
                    .semantic_kind = GenericStreamItemSemanticKind::gap,
                    .diagnostic = conservative_gap_diagnostic(),
                };
            }
            rows.push_back(BuiltStreamRow {
                .row = std::move(gap_row),
                .stability = StreamMaterializationStability::stable,
            });
            gap_item_emitted = true;
            if (rows.size() >= target_count) {
                break;
            }
        }

        if (flow_protocol == ProtocolId::tcp && !trimmed_tcp_payload && !direction_tainted_by_gap) {
            if (append_tls_stream_items(rows, candidate, payload_span)) {
                continue;
            }
        }

        if (flow_protocol == ProtocolId::udp) {
            const auto& directional_key = use_a ? flow_key_a : flow_key_b;
            const bool handled_quic = directional_key.has_value() &&
                std::visit(
                    [&](const auto& typed_flow_key) {
                        return append_quic_stream_items_for_packet(
                            rows,
                            session,
                            flow_index,
                            typed_flow_key,
                            bounded_direction_packets,
                            packet,
                            direction_text,
                            payload_span,
                            quic_stream_confirmed,
                            quic_initial_secret_connection_id.has_value()
                                ? std::span<const std::uint8_t>(
                                    quic_initial_secret_connection_id->data(),
                                    quic_initial_secret_connection_id->size())
                                : std::span<const std::uint8_t> {}
                        );
                    },
                    *directional_key
                );

            if (handled_quic) {
                continue;
            }
        }

        std::string label = fallback_stream_label(flow_protocol);
        std::optional<HttpStreamItemSummaryDetails> http_summary {};
        std::optional<DnsStreamItemSummaryDetails> dns_summary {};
        std::optional<DhcpStreamItemSummaryDetails> dhcp_summary {};
        if (direction_tainted_by_gap) {
            if (!direction_policy.fallback_label.empty()) {
                label = direction_policy.fallback_label;
            }
        } else if (!trimmed_tcp_payload) {
            const auto packet_bytes = session.read_packet_data(packet);
            if (!packet_bytes.empty()) {
                PacketDetailsService details_service {};
                if (const auto details = details_service.decode(packet_bytes, packet); details.has_value()) {
                    const auto classification =
                        classify_packet_local_stream_item(
                            *details,
                            flow_protocol,
                            connection_flow_hint,
                            payload_span
                        );
                    label = classification.label;
                    http_summary = classification.http_summary;
                    dns_summary = classification.dns_summary;
                    dhcp_summary = classification.dhcp_summary;
                }
            }
        }
        auto row = make_stream_item_row(
            0U,
            direction_text,
            label,
            payload_span.size(),
            packet,
            {},
            {},
            {}
        );
        row.materialization_stability = StreamMaterializationStability::stable;
        if (direction_tainted_by_gap) {
            if (direction_policy.fallback_family == StreamItemSemanticFamily::http) {
                row.semantic_family = StreamItemSemanticFamily::http;
                row.http_summary = HttpStreamItemSummaryDetails {
                    .semantic_kind = HttpStreamItemSemanticKind::partial_payload,
                    .diagnostic = conservative_gap_diagnostic(),
                };
            } else if (direction_policy.fallback_family == StreamItemSemanticFamily::tls) {
                row.semantic_family = StreamItemSemanticFamily::tls;
                row.tls_semantic_kind = TlsStreamItemSemanticKind::gap;
            } else {
                row.semantic_family = StreamItemSemanticFamily::generic;
                row.generic_summary = generic_stream_summary_for_protocol(
                    flow_protocol,
                    conservative_gap_diagnostic()
                );
            }
        } else {
            if (http_summary.has_value()) {
                row.semantic_family = StreamItemSemanticFamily::http;
                row.http_summary = std::move(http_summary);
            } else if (dhcp_summary.has_value()) {
                row.semantic_family = StreamItemSemanticFamily::dhcp;
                row.dhcp_summary = std::move(dhcp_summary);
            } else if (dns_summary.has_value()) {
                row.semantic_family = StreamItemSemanticFamily::dns;
                row.dns_summary = std::move(dns_summary);
            } else {
                row.semantic_family = StreamItemSemanticFamily::generic;
                row.generic_summary = generic_stream_summary_for_protocol(flow_protocol);
            }
        }
        rows.push_back(BuiltStreamRow {
            .row = std::move(row),
            .stability = StreamMaterializationStability::stable,
        });
    }
}

std::vector<PacketRow> slice_connection_packets(
    const session_detail::SelectedFlowPacketAccessSource& source,
    const std::size_t offset,
    const std::size_t limit
) {
    if (limit == 0U) {
        return {};
    }

    const auto merged_read = session_detail::read_selected_flow_merged_range(
        source,
        static_cast<std::uint64_t>(offset),
        static_cast<std::uint64_t>(limit)
    );
    if (!merged_read) {
        return {};
    }

    std::vector<PacketRow> rows {};
    rows.reserve(merged_read.packets.size());
    for (const auto& merged_packet : merged_read.packets) {
        auto row = make_packet_row(
            merged_packet.packet,
            merged_packet.direction == Direction::a_to_b ? kDirectionAToB : kDirectionBToA
        );
        row.row_number = merged_packet.flow_local_packet_number;
        rows.push_back(std::move(row));
    }
    return rows;
}

std::optional<PacketRef> connection_packet_at(
    const session_detail::SelectedFlowPacketAccessSource& source,
    const std::uint64_t flow_packet_index
) {
    const auto lookup = session_detail::selected_flow_packet_at(source, flow_packet_index);
    return lookup.packet.has_value() ? std::optional<PacketRef> {lookup.packet->packet} : std::nullopt;
}

std::optional<PacketRef> find_packet_in_state_metadata(const CaptureState& state, const std::uint64_t packet_index) {
    for (const auto* connection : state.ipv4_connections.list()) {
        const auto packet = find_packet_in_connection(*connection, packet_index);
        if (packet.has_value()) {
            return packet;
        }
    }

    for (const auto* connection : state.ipv6_connections.list()) {
        const auto packet = find_packet_in_connection(*connection, packet_index);
        if (packet.has_value()) {
            return packet;
        }
    }

    const auto unrecognized_packet = std::find_if(
        state.unrecognized_packets.begin(),
        state.unrecognized_packets.end(),
        [packet_index](const UnrecognizedPacketRecord& record) {
            return record.packet.packet_index == packet_index;
        }
    );
    if (unrecognized_packet != state.unrecognized_packets.end()) {
        return unrecognized_packet->packet;
    }

    return std::nullopt;
}

std::optional<CapturePacketLocatorEntry> find_packet_locator_entry(
    const std::span<const CapturePacketLocatorEntry> entries,
    const std::uint64_t packet_index
) {
    if (entries.empty()) {
        return std::nullopt;
    }

    const auto it = std::upper_bound(
        entries.begin(),
        entries.end(),
        packet_index,
        [](const std::uint64_t target_packet_index, const CapturePacketLocatorEntry& entry) {
            return target_packet_index < entry.packet_index;
        }
    );
    if (it == entries.begin()) {
        return std::nullopt;
    }

    return *std::prev(it);
}

PacketRef build_packet_ref_from_located_packet(const RawPcapPacket& packet) {
    return packet_ref_from_raw_packet(packet);
}

template <typename Reader>
SourcePacketLookupResult find_packet_via_locator_with_reader(
    Reader& reader,
    const std::filesystem::path& source_capture_path,
    const std::span<const CapturePacketLocatorEntry> entries,
    const std::uint64_t packet_index
) {
    const auto anchor = find_packet_locator_entry(entries, packet_index);
    if (!anchor.has_value()) {
        return SourcePacketLookupResult {
            .status = SourcePacketLookupStatus::locator_unavailable,
        };
    }
    if (!reader.open(source_capture_path, anchor->file_offset, anchor->packet_index)) {
        return SourcePacketLookupResult {
            .status = SourcePacketLookupStatus::source_read_failed,
        };
    }

    while (const auto packet = reader.read_next()) {
        if (packet->packet_index == packet_index) {
            auto source_packet = std::move(*packet);
            return SourcePacketLookupResult {
                .status = SourcePacketLookupStatus::found,
                .packet = build_packet_ref_from_located_packet(source_packet),
                .source_packet = std::move(source_packet),
            };
        }
        if (packet->packet_index > packet_index) {
            return SourcePacketLookupResult {
                .status = SourcePacketLookupStatus::source_read_failed,
            };
        }
    }

    return SourcePacketLookupResult {
        .status = SourcePacketLookupStatus::source_read_failed,
    };
}

SourcePacketLookupResult find_packet_in_source_capture(
    const CaptureSourceInfo& source_info,
    const std::filesystem::path& source_capture_path,
    const std::span<const CapturePacketLocatorEntry> entries,
    const std::uint64_t packet_index
) {
    switch (source_info.format) {
    case CaptureSourceFormat::classic_pcap: {
        PcapReader reader {};
        return find_packet_via_locator_with_reader(reader, source_capture_path, entries, packet_index);
    }
    case CaptureSourceFormat::pcapng: {
        PcapNgReader reader {};
        return find_packet_via_locator_with_reader(reader, source_capture_path, entries, packet_index);
    }
    default:
        return SourcePacketLookupResult {
            .status = SourcePacketLookupStatus::unsupported_format,
        };
    }
}

std::optional<SelectedFlowPacketContext> connection_packet_context_at(
    const session_detail::SelectedFlowPacketAccessSource& source,
    const std::uint64_t flow_packet_index
) {
    const auto lookup = session_detail::selected_flow_packet_at(source, flow_packet_index);
    if (!lookup.packet.has_value()) {
        return std::nullopt;
    }
    return SelectedFlowPacketContext {
        .packet = lookup.packet->packet,
        .flow_packet_index = lookup.packet->flow_local_packet_number,
        .direction = lookup.packet->direction,
    };
}

std::optional<SelectedFlowPacketContext> find_packet_context_in_connection(
    const session_detail::SelectedFlowPacketAccessSource& source,
    const std::uint64_t packet_index
) {
    const auto lookup = session_detail::selected_flow_packet_context_for_packet_index(source, packet_index);
    if (!lookup.packet.has_value()) {
        return std::nullopt;
    }
    return SelectedFlowPacketContext {
        .packet = lookup.packet->packet,
        .flow_packet_index = lookup.packet->flow_local_packet_number,
        .direction = lookup.packet->direction,
    };
}

std::vector<PacketRef> merge_packet_refs_by_index(
    const std::span<const PacketRef> packets_a,
    const std::span<const PacketRef> packets_b
) {
    std::vector<PacketRef> merged_packets {};
    merged_packets.reserve(packets_a.size() + packets_b.size());
    merged_packets.insert(merged_packets.end(), packets_a.begin(), packets_a.end());
    merged_packets.insert(merged_packets.end(), packets_b.begin(), packets_b.end());
    std::sort(merged_packets.begin(), merged_packets.end(), [](const PacketRef& left, const PacketRef& right) {
        return left.packet_index < right.packet_index;
    });
    return merged_packets;
}

std::uint64_t packet_timestamp_us(const PacketRef& packet) noexcept;

std::vector<BuiltStreamRow> build_flow_stream_items_bounded(
    const CaptureSession& session,
    const session_detail::CanonicalFlowMetadata& flow,
    const session_detail::SelectedFlowPacketAccessSource& packet_source,
    const std::size_t flow_index,
    const std::size_t max_packets_to_scan,
    const std::size_t target,
    const AnalysisSettings& analysis_settings,
    const bool strict_protocol_budget = false
) {
    const auto flow_protocol = protocol_id(flow);
    std::vector<BuiltStreamRow> rows {};

    const auto total_packets = selected_flow_packet_count(packet_source);
    rows.reserve(std::min(target, total_packets));

    DirectionalStreamPolicy direction_policy_a {};
    DirectionalStreamPolicy direction_policy_b {};
    const auto bounded_prefix = load_selected_flow_packet_prefix_window(packet_source, max_packets_to_scan);
    const auto direction_packets_a =
        std::span<const PacketRef>(bounded_prefix.packets_a.data(), bounded_prefix.packets_a.size());
    const auto direction_packets_b =
        std::span<const PacketRef>(bounded_prefix.packets_b.data(), bounded_prefix.packets_b.size());
    if (flow_protocol == ProtocolId::tcp) {
        const auto effective_hint = effective_protocol_hint(flow, analysis_settings);
        const auto probe_a = collect_direction_transport_prefix_bytes(session, flow_index, direction_packets_a);
        const auto probe_b = collect_direction_transport_prefix_bytes(session, flow_index, direction_packets_b);
        const auto tls_result_a = sniff_tls_prefix(probe_a.bytes);
        const auto tls_result_b = sniff_tls_prefix(probe_b.bytes);
        const auto http_result_a = sniff_http_prefix(probe_a.bytes);
        const auto http_result_b = sniff_http_prefix(probe_b.bytes);

        const auto should_run_tls = [&](const StreamPrefixPrecheckResult result) {
            if (is_strong_http_stream_hint(effective_hint)) {
                if (result == StreamPrefixPrecheckResult::positive) {
                    return true;
                }
                return false;
            }

            if (result == StreamPrefixPrecheckResult::negative && !is_strong_tls_stream_hint(effective_hint)) {
                return false;
            }

            return true;
        };

        const auto should_run_http = [&](const StreamPrefixPrecheckResult result) {
            if (is_strong_tls_stream_hint(effective_hint)) {
                if (result == StreamPrefixPrecheckResult::positive) {
                    return true;
                }
                return false;
            }

            if (result == StreamPrefixPrecheckResult::negative) {
                return false;
            }

            return true;
        };

        if (strict_protocol_budget) {
            auto start_cursor = [&](const std::string_view direction_text,
                                    const Direction direction,
                                    const std::span<const PacketRef> direction_packets,
                                    const StreamPrefixPrecheckResult tls_result,
                                    const StreamPrefixPrecheckResult http_result) {
                ProtocolAwareStreamCursor cursor {
                    .mode = ProtocolAwareStreamMode::none,
                    .direction_text = direction_text,
                    .direction = direction,
                    .direction_packets = direction_packets,
                    .next_skip_count = 0U,
                    .policy = {},
                    .current_row = std::nullopt,
                    .exhausted = true,
                };

                if (should_run_tls(tls_result)) {
                    cursor.mode = ProtocolAwareStreamMode::tls;
                    cursor.exhausted = false;
                    advance_protocol_aware_stream_cursor(cursor, session, flow_index);
                }

                if (!cursor.current_row.has_value() && !cursor.policy.used_reassembly && should_run_http(http_result)) {
                    cursor = ProtocolAwareStreamCursor {
                        .mode = ProtocolAwareStreamMode::http,
                        .direction_text = direction_text,
                        .direction = direction,
                        .direction_packets = direction_packets,
                        .next_skip_count = 0U,
                        .policy = {},
                        .current_row = std::nullopt,
                        .exhausted = false,
                    };
                    advance_protocol_aware_stream_cursor(cursor, session, flow_index);
                }

                return cursor;
            };

            auto cursor_a = start_cursor(
                kDirectionAToB,
                Direction::a_to_b,
                direction_packets_a,
                tls_result_a,
                http_result_a
            );
            auto cursor_b = start_cursor(
                kDirectionBToA,
                Direction::b_to_a,
                direction_packets_b,
                tls_result_b,
                http_result_b
            );

            while (rows.size() < target && (cursor_a.current_row.has_value() || cursor_b.current_row.has_value())) {
                const bool use_a = !cursor_b.current_row.has_value() ||
                    (cursor_a.current_row.has_value() &&
                        first_stream_packet_index(*cursor_a.current_row) <= first_stream_packet_index(*cursor_b.current_row));
                auto& cursor = use_a ? cursor_a : cursor_b;
                rows.push_back(std::move(*cursor.current_row));
                advance_protocol_aware_stream_cursor(cursor, session, flow_index);
            }

            direction_policy_a = std::move(cursor_a.policy);
            direction_policy_b = std::move(cursor_b.policy);
        } else {
            if (should_run_tls(tls_result_a)) {
                direction_policy_a = append_tls_stream_items_from_reassembly(
                    rows,
                    session,
                    flow_index,
                    kDirectionAToB,
                    Direction::a_to_b,
                    direction_packets_a
                );
            }

            if (should_run_tls(tls_result_b)) {
                direction_policy_b = append_tls_stream_items_from_reassembly(
                    rows,
                    session,
                    flow_index,
                    kDirectionBToA,
                    Direction::b_to_a,
                    direction_packets_b
                );
            }
            if (!direction_policy_a.used_reassembly) {
                if (should_run_http(http_result_a)) {
                    direction_policy_a = append_http_stream_items_from_reassembly(
                        rows,
                        session,
                        flow_index,
                        kDirectionAToB,
                        Direction::a_to_b,
                        direction_packets_a
                    );
                }
            }
            if (!direction_policy_b.used_reassembly) {
                if (should_run_http(http_result_b)) {
                    direction_policy_b = append_http_stream_items_from_reassembly(
                        rows,
                        session,
                        flow_index,
                        kDirectionBToA,
                        Direction::b_to_a,
                        direction_packets_b
                    );
                }
            }
        }
    }

    if (rows.size() < target) {
        append_connection_stream_items_bounded(
            rows,
            session,
            flow_index,
            flow,
            std::span<const SelectedFlowWindowPacket>(
                bounded_prefix.merged_packets.data(),
                bounded_prefix.merged_packets.size()),
            direction_packets_a,
            direction_packets_b,
            flow_protocol,
            target,
            max_packets_to_scan,
            direction_policy_a,
            direction_policy_b
        );
    }

    std::stable_sort(rows.begin(), rows.end(), [](const BuiltStreamRow& left, const BuiltStreamRow& right) {
        return first_stream_packet_index(left) < first_stream_packet_index(right);
    });
    propagate_tls_negotiated_context(rows);

    for (std::size_t index = 0; index < rows.size(); ++index) {
        rows[index].row.stream_item_index = static_cast<std::uint64_t>(index + 1U);
    }

    if (rows.size() > target) {
        rows.resize(target);
    }

    return rows;
}

std::vector<StreamItemRow> project_built_stream_rows(
    const std::vector<BuiltStreamRow>& rows,
    const std::size_t limit
) {
    const auto slice_end = std::min(rows.size(), limit);
    std::vector<StreamItemRow> projected {};
    projected.reserve(slice_end);
    for (std::size_t index = 0U; index < slice_end; ++index) {
        projected.push_back(rows[index].row);
    }
    return projected;
}

std::uint8_t encode_stream_stability(const StreamMaterializationStability stability) noexcept {
    return static_cast<std::uint8_t>(stability);
}

StreamMaterializationStability decode_stream_stability(const std::uint8_t stability_code) noexcept {
    switch (static_cast<StreamMaterializationStability>(stability_code)) {
    case StreamMaterializationStability::window_incomplete:
        return StreamMaterializationStability::window_incomplete;
    case StreamMaterializationStability::pagination_lookahead:
        return StreamMaterializationStability::pagination_lookahead;
    case StreamMaterializationStability::stable:
    default:
        return StreamMaterializationStability::stable;
    }
}

std::size_t first_unstable_stream_row_index(const std::vector<BuiltStreamRow>& rows) noexcept {
    for (std::size_t index = 0U; index < rows.size(); ++index) {
        if (rows[index].stability != StreamMaterializationStability::stable) {
            return index;
        }
    }
    return rows.size();
}

}  // namespace

void CaptureSession::reset_runtime_state() noexcept {
    capture_path_.clear();
    source_capture_path_.clear();
    input_path_.clear();
    source_info_ = {};
    input_file_size_ = 0;
    state_ = {};
    v16_storage_.reset();
    analysis_settings_ = {};
    opened_from_index_ = false;
    flow_grouping_ignores_vlan_and_mpls_layers_ = false;
    flow_grouping_ignores_gtpu_teids_ = false;
    flow_grouping_ignores_non_terminal_ip_endpoints_ = false;
    has_loaded_state_ = false;
    last_open_error_text_.clear();
    selected_flow_full_packet_cache_.reset();
    selected_flow_packet_cache_.reset();
    selected_flow_tcp_prefix_context_.reset();
    selected_flow_stream_context_.reset();
    listed_connections_cache_.reset();
    general_statistics_cache_.reset();
    protocol_path_summary_cache_.fill(std::nullopt);
    quic_initial_connection_id_cache_.clear();
    selected_flow_tcp_payload_suppression_.reset();
    selected_flow_stream_context_generation_ = 0U;
}

CaptureSession::CaptureSession(CaptureSession&& other) noexcept {
    swap(other);
    clear_runtime_caches_after_transfer();
    other.clear_runtime_caches_after_transfer();
}

CaptureSession& CaptureSession::operator=(CaptureSession&& other) noexcept {
    if (this == &other) {
        return *this;
    }

    reset_runtime_state();
    swap(other);
    clear_runtime_caches_after_transfer();
    other.clear_runtime_caches_after_transfer();
    return *this;
}

void CaptureSession::swap(CaptureSession& other) noexcept {
    using std::swap;

    swap(capture_path_, other.capture_path_);
    swap(source_capture_path_, other.source_capture_path_);
    swap(input_path_, other.input_path_);
    swap(source_info_, other.source_info_);
    swap(input_file_size_, other.input_file_size_);
    swap(state_, other.state_);
    swap(v16_storage_, other.v16_storage_);
    swap(analysis_settings_, other.analysis_settings_);
    swap(opened_from_index_, other.opened_from_index_);
    swap(flow_grouping_ignores_vlan_and_mpls_layers_, other.flow_grouping_ignores_vlan_and_mpls_layers_);
    swap(flow_grouping_ignores_gtpu_teids_, other.flow_grouping_ignores_gtpu_teids_);
    swap(flow_grouping_ignores_non_terminal_ip_endpoints_, other.flow_grouping_ignores_non_terminal_ip_endpoints_);
    swap(has_loaded_state_, other.has_loaded_state_);
    swap(partial_open_, other.partial_open_);
    swap(partial_open_failure_, other.partial_open_failure_);
    swap(last_open_error_text_, other.last_open_error_text_);
    swap(selected_flow_full_packet_cache_, other.selected_flow_full_packet_cache_);
    swap(selected_flow_packet_cache_, other.selected_flow_packet_cache_);
    swap(selected_flow_tcp_prefix_context_, other.selected_flow_tcp_prefix_context_);
    swap(selected_flow_stream_context_, other.selected_flow_stream_context_);
    swap(listed_connections_cache_, other.listed_connections_cache_);
    swap(general_statistics_cache_, other.general_statistics_cache_);
    swap(protocol_path_summary_cache_, other.protocol_path_summary_cache_);
    swap(quic_initial_connection_id_cache_, other.quic_initial_connection_id_cache_);
    swap(selected_flow_tcp_payload_suppression_, other.selected_flow_tcp_payload_suppression_);
    swap(selected_flow_stream_context_generation_, other.selected_flow_stream_context_generation_);
}

bool CaptureSession::open_capture(const std::filesystem::path& path) {
    return open_capture(path, CaptureImportOptions {}, nullptr);
}

bool CaptureSession::open_capture(const std::filesystem::path& path, OpenContext* ctx) {
    return open_capture(path, CaptureImportOptions {}, ctx);
}

bool CaptureSession::open_capture(const std::filesystem::path& path, const CaptureImportOptions& options) {
    return open_capture(path, options, nullptr);
}

bool CaptureSession::open_capture(const std::filesystem::path& path, const CaptureImportOptions& options, OpenContext* ctx) {
    last_open_error_text_.clear();
    partial_open_ = false;
    partial_open_failure_ = {};
    OpenContext local_ctx {};
    OpenContext* effective_ctx = (ctx != nullptr) ? ctx : &local_ctx;
    effective_ctx->clear_failure();
    debug::log_if<debug::kDebugOpen>([&]() {
        std::clog << "open_capture: " << path.string() << " mode=unified\n";
    });
    const auto started_at = std::chrono::steady_clock::now();
    PerfOpenLogger perf_logger {};
    const auto operation_type = PerfOpenOperationType::capture;

    CaptureImporter importer {};
    CaptureState imported_state {};
    const auto import_result = importer.import_capture_result(path, imported_state, options, effective_ctx);

    if (import_result == CaptureImportResult::failure) {
        debug::log_if<debug::kDebugOpen>([&]() {
            std::clog << "open_capture failed: " << path.string() << '\n';
        });
        const auto failureText = build_open_failure_message(effective_ctx, fallback_open_failure("capture import failed"));
        reset_runtime_state();
        last_open_error_text_ = failureText;
        log_open_result(
            perf_logger,
            operation_type,
            path,
            false,
            started_at,
            summary(),
            opened_from_index(),
            has_source_capture()
        );
        return false;
    }

    capture_path_ = path;
    source_capture_path_ = path;
    input_path_ = path;
    state_ = imported_state;
    v16_storage_.reset();
    analysis_settings_ = options.settings;
    opened_from_index_ = false;
    flow_grouping_ignores_vlan_and_mpls_layers_ = options.settings.ignore_vlan_and_mpls_layers_when_grouping_flows;
    flow_grouping_ignores_gtpu_teids_ = options.settings.ignore_gtpu_teids_when_grouping_inner_flows;
    flow_grouping_ignores_non_terminal_ip_endpoints_ =
        options.settings.ignore_non_terminal_ip_endpoints_when_grouping_flows;
    has_loaded_state_ = true;
    partial_open_ = (import_result == CaptureImportResult::partial_success_with_warning);
    partial_open_failure_ = effective_ctx->failure;
    source_info_ = {};
    selected_flow_full_packet_cache_.reset();
    selected_flow_packet_cache_.reset();
    selected_flow_tcp_prefix_context_.reset();
    listed_connections_cache_.reset();
    general_statistics_cache_.reset();
    protocol_path_summary_cache_.fill(std::nullopt);
    quic_initial_connection_id_cache_.clear();
    selected_flow_tcp_payload_suppression_.reset();
    if (!read_capture_source_info(path, source_info_)) {
        source_info_.capture_path = path;
        std::error_code error {};
        input_file_size_ = std::filesystem::is_regular_file(path, error) && !error
            ? std::filesystem::file_size(path, error)
            : 0U;
        if (error) {
            input_file_size_ = 0U;
        }
    } else {
        input_file_size_ = source_info_.file_size;
    }

    debug::log_if<debug::kDebugOpen>([&]() {
        std::clog << (partial_open_ ? "open_capture partial: " : "open_capture succeeded: ") << path.string() << '\n';
    });
    log_open_result(
        perf_logger,
        operation_type,
        path,
        true,
        started_at,
        summary(),
        opened_from_index(),
        has_source_capture()
    );
    return true;
}

bool CaptureSession::open_input(const std::filesystem::path& path) {
    return open_input(path, nullptr);
}

bool CaptureSession::open_input(const std::filesystem::path& path, OpenContext* ctx) {
    if (looks_like_index_file(path)) {
        return load_index(path, ctx);
    }

    return open_capture(path, ctx);
}

bool CaptureSession::save_index(const std::filesystem::path& index_path) const {
    return save_index(index_path, {}, nullptr);
}

bool CaptureSession::save_index(
    const std::filesystem::path& index_path,
    const IndexSaveOptions& options,
    std::string* out_error_text
) const {
    if (!has_source_capture()) {
        return false;
    }

    if (uses_v16_storage()) {
        CaptureSourceInfo source_info {};
        if (!read_capture_source_info(capture_path_, source_info)) {
            if (out_error_text != nullptr) {
                *out_error_text = "Failed to read source capture information.";
            }
            return false;
        }

        CaptureIndexWriter writer {};
        return writer.rewrite_v16_with_source_header(
            index_path,
            v16_storage_->index_path,
            source_info,
            options,
            out_error_text
        );
    }

    const auto connections = session_detail::list_connections(state_);
    const auto general_statistics = session_detail::build_capture_general_statistics(
        connections,
        kCaptureGeneralStatisticsTopSummaryCapacity
    );
    const auto protocol_path_display_statistics =
        session_detail::build_protocol_path_display_statistics(state_, connections);
    const auto scope = partial_open_ ? CaptureStatisticsScope::partial : CaptureStatisticsScope::complete;
    const detail::CaptureIndexV16FastStatisticsTier fast_tier {
        .capture_statistics_snapshot = session_detail::make_capture_statistics_snapshot(
            state_.packet_statistics,
            general_statistics,
            scope
        ),
        .capture_import_settings = state_.capture_import_settings,
        .protocol_path_registry = state_.protocol_path_registry,
        .non_terminal_ip_context_registry = state_.non_terminal_ip_context_registry,
        .protocol_path_display_statistics = protocol_path_display_statistics,
    };

    const auto target_payload_bytes = std::max<std::uint64_t>(8U, options.max_connection_section_payload_bytes);
    const CaptureIndexV16PacketRefDetailLayoutOptions layout_options {
        .target_section_payload_bytes = target_payload_bytes,
        .target_unrecognized_directory_section_payload_bytes = target_payload_bytes,
        .target_unrecognized_reason_blob_section_payload_bytes = target_payload_bytes,
        .target_packet_locator_section_payload_bytes = target_payload_bytes,
    };
    auto plan_result = session_detail::build_capture_index_v16_write_plan(state_, layout_options);
    if (!plan_result) {
        if (out_error_text != nullptr) {
            *out_error_text = plan_result.error_detail.empty()
                ? "Failed to prepare v16 index."
                : plan_result.error_detail;
        }
        return false;
    }

    CaptureSourceInfo source_info {};
    if (!read_capture_source_info(capture_path_, source_info)) {
        if (out_error_text != nullptr) {
            *out_error_text = "Failed to read source capture information.";
        }
        return false;
    }

    CaptureIndexWriter writer {};
    return writer.write_v16(index_path, source_info, fast_tier, plan_result.plan, options, out_error_text);
}

bool CaptureSession::load_index(const std::filesystem::path& index_path) {
    return load_index(index_path, nullptr);
}

bool CaptureSession::load_index(const std::filesystem::path& index_path, OpenContext* ctx) {
    last_open_error_text_.clear();
    OpenContext local_ctx {};
    OpenContext* effective_ctx = (ctx != nullptr) ? ctx : &local_ctx;
    effective_ctx->clear_failure();
    debug::log_if<debug::kDebugIndexLoad>([&]() {
        std::clog << "load_index: " << index_path.string() << '\n';
    });
    const auto started_at = std::chrono::steady_clock::now();
    PerfOpenLogger perf_logger {};

    CaptureIndexReader reader {};
    detail::CaptureIndexV16CompleteReadResult read_result {};
    if (!reader.read_v16_complete(index_path, read_result, effective_ctx)) {
        debug::log_if<debug::kDebugIndexLoad>([&]() {
            std::clog << "load_index failed: " << index_path.string() << '\n';
        });
        const auto fallback_failure = reader.last_error().has_details()
            ? reader.last_error()
            : fallback_open_failure("index read failed");
        const auto failureText = build_open_failure_message(effective_ctx, fallback_failure);
        reset_runtime_state();
        last_open_error_text_ = failureText;
        log_open_result(
            perf_logger,
            PerfOpenOperationType::index_load,
            index_path,
            false,
            started_at,
            summary(),
            opened_from_index(),
            has_source_capture()
        );
        return false;
    }

    if (!load_v16_index_result(index_path, std::move(read_result))) {
        log_open_result(
            perf_logger,
            PerfOpenOperationType::index_load,
            index_path,
            false,
            started_at,
            summary(),
            opened_from_index(),
            has_source_capture()
        );
        return false;
    }

    debug::log_if<debug::kDebugIndexLoad>([&]() {
        std::clog << "load_index succeeded: " << index_path.string() << '\n';
    });
    log_open_result(
        perf_logger,
        PerfOpenOperationType::index_load,
        index_path,
        true,
        started_at,
        summary(),
        opened_from_index(),
        has_source_capture()
    );
    return true;
}

bool CaptureSession::uses_v16_storage() const noexcept {
    return v16_storage_.has_value();
}

bool CaptureSession::load_v16_index_for_testing(const std::filesystem::path& index_path) {
    std::ifstream stream {index_path, std::ios::binary};
    if (!stream.is_open()) {
        reset_runtime_state();
        last_open_error_text_ = "v16 index read failed";
        return false;
    }

    auto result = detail::read_capture_index_v16(stream);
    return load_v16_index_result(index_path, std::move(result));
}

bool CaptureSession::load_v16_index_result(
    const std::filesystem::path& index_path,
    detail::CaptureIndexV16CompleteReadResult result
) {
    last_open_error_text_.clear();
    if (!result) {
        reset_runtime_state();
        last_open_error_text_ = result.error_detail.empty()
            ? "v16 index read failed"
            : result.error_detail;
        return false;
    }

    auto flows = build_v16_flow_catalog(result.metadata);
    if (!flows.has_value()) {
        reset_runtime_state();
        last_open_error_text_ = "v16 index metadata has invalid canonical flow ordinals";
        return false;
    }

    reset_runtime_state();
    input_path_ = index_path;
    source_info_ = CaptureSourceInfo {
        .capture_path = detail::filesystem_path_from_generic_utf8(result.header.source_capture_path_utf8),
        .format = result.header.source_format,
        .file_size = result.header.source_file_size,
        .last_write_time = result.header.source_last_write_time,
        .content_fingerprint = result.header.source_content_fingerprint,
    };
    source_capture_path_ = source_info_.capture_path;
    state_.summary = CaptureSummary {
        .packet_count = result.fast_statistics_tier.capture_statistics_snapshot.total_packet_count,
        .flow_count = result.fast_statistics_tier.capture_statistics_snapshot.total_flow_count,
        .total_bytes = result.fast_statistics_tier.capture_statistics_snapshot.total_original_bytes,
    };
    state_.packet_statistics = session_detail::project_packet_statistics_from_snapshot(
        result.fast_statistics_tier.capture_statistics_snapshot
    );
    state_.capture_import_settings = result.fast_statistics_tier.capture_import_settings;
    state_.protocol_path_registry = result.fast_statistics_tier.protocol_path_registry;
    state_.non_terminal_ip_context_registry = result.fast_statistics_tier.non_terminal_ip_context_registry;
    opened_from_index_ = true;
    flow_grouping_ignores_vlan_and_mpls_layers_ =
        capture_import_settings_bool_value(
            state_.capture_import_settings,
            kCaptureImportSettingIgnoreVlanAndMplsLayersWhenGroupingFlows
        ).value_or(false);
    flow_grouping_ignores_gtpu_teids_ =
        capture_import_settings_bool_value(
            state_.capture_import_settings,
            kCaptureImportSettingIgnoreGtpuTeidsWhenGroupingInnerFlows
        ).value_or(false);
    flow_grouping_ignores_non_terminal_ip_endpoints_ =
        capture_import_settings_bool_value(
            state_.capture_import_settings,
            kCaptureImportSettingIgnoreNonTerminalIpEndpointsWhenGroupingFlows
        ).value_or(false);
    has_loaded_state_ = true;
    partial_open_ = result.fast_statistics_tier.capture_statistics_snapshot.scope == CaptureStatisticsScope::partial;
    partial_open_failure_ = partial_open_
        ? OpenFailureInfo {.reason = "Statistics cover successfully imported packets only; the capture was opened partially."}
        : OpenFailureInfo {};
    {
        std::error_code error {};
        input_file_size_ = std::filesystem::is_regular_file(index_path, error) && !error
            ? std::filesystem::file_size(index_path, error)
            : 0U;
        if (error) {
            input_file_size_ = 0U;
        }
    }
    if (validate_capture_source(source_info_)) {
        capture_path_ = source_info_.capture_path;
    }

    v16_storage_ = V16BackedSessionStorage {
        .index_path = index_path,
        .header = std::move(result.header),
        .fast_statistics_tier = std::move(result.fast_statistics_tier),
        .metadata = std::move(result.metadata),
        .flows = std::move(*flows),
        .general_statistics = {},
    };
    v16_storage_->general_statistics = session_detail::project_general_statistics_from_snapshot(
        v16_storage_->fast_statistics_tier.capture_statistics_snapshot
    );
    return true;
}

std::unique_ptr<session_detail::SelectedFlowPacketAccessSource>
CaptureSession::make_selected_flow_packet_access_source_for_flow(const std::size_t flow_index) const {
    if (uses_v16_storage()) {
        if (flow_index >= v16_storage_->flows.size()) {
            return {};
        }
        return std::make_unique<session_detail::CaptureIndexV16SelectedFlowPacketAccessSource>(
            v16_storage_->index_path,
            v16_storage_->metadata,
            static_cast<std::uint32_t>(v16_storage_->flows[flow_index].canonical_index)
        );
    }

    const auto& connections = listed_connections();
    if (flow_index >= connections.size()) {
        return {};
    }
    const auto& connection = connections[flow_index];
    if (connection.family == FlowAddressFamily::ipv4) {
        return std::make_unique<session_detail::ResidentSelectedFlowPacketAccessSource>(*connection.ipv4);
    }
    return std::make_unique<session_detail::ResidentSelectedFlowPacketAccessSource>(*connection.ipv6);
}

std::unique_ptr<session_detail::UnrecognizedPacketAccessSource>
CaptureSession::make_unrecognized_packet_access_source_for_capture() const {
    if (uses_v16_storage()) {
        return std::make_unique<session_detail::CaptureIndexV16UnrecognizedPacketAccessSource>(
            v16_storage_->index_path,
            v16_storage_->metadata
        );
    }

    return std::make_unique<session_detail::ResidentUnrecognizedPacketAccessSource>(
        std::span<const UnrecognizedPacketRecord>(
            state_.unrecognized_packets.data(),
            state_.unrecognized_packets.size()
        )
    );
}

std::optional<session_detail::CanonicalFlowMetadata> CaptureSession::selected_flow_metadata(
    const std::size_t flow_index,
    bool* listed_connections_cache_hit
) const {
    if (uses_v16_storage()) {
        if (listed_connections_cache_hit != nullptr) {
            *listed_connections_cache_hit = true;
        }
        if (flow_index >= v16_storage_->flows.size()) {
            return std::nullopt;
        }
        return v16_storage_->flows[flow_index];
    }

    bool cache_hit = false;
    const auto& connections = listed_connections(&cache_hit);
    if (listed_connections_cache_hit != nullptr) {
        *listed_connections_cache_hit = cache_hit;
    }
    if (flow_index >= connections.size()) {
        return std::nullopt;
    }
    return session_detail::make_canonical_flow_metadata(flow_index, connections[flow_index]);
}

bool CaptureSession::has_capture() const noexcept {
    return has_loaded_state_;
}

bool CaptureSession::has_source_capture() const noexcept {
    return !capture_path_.empty();
}

bool CaptureSession::source_capture_accessible() const noexcept {
    if (capture_path_.empty()) {
        return false;
    }

    std::error_code error {};
    if (!std::filesystem::is_regular_file(capture_path_, error) || error) {
        return false;
    }

    std::ifstream stream {capture_path_, std::ios::binary};
    return stream.is_open();
}

bool CaptureSession::opened_from_index() const noexcept {
    return opened_from_index_;
}

std::optional<std::uint32_t> CaptureSession::loaded_index_revision() const noexcept {
    if (!v16_storage_.has_value()) {
        return std::nullopt;
    }
    return v16_storage_->header.index_revision;
}

bool CaptureSession::flow_grouping_ignores_vlan_and_mpls_layers() const noexcept {
    return flow_grouping_ignores_vlan_and_mpls_layers_;
}

bool CaptureSession::flow_grouping_ignores_gtpu_teids() const noexcept {
    return flow_grouping_ignores_gtpu_teids_;
}

bool CaptureSession::flow_grouping_ignores_non_terminal_ip_endpoints() const noexcept {
    return flow_grouping_ignores_non_terminal_ip_endpoints_;
}

bool CaptureSession::is_partial_open() const noexcept {
    return partial_open_;
}

const OpenFailureInfo& CaptureSession::partial_open_failure() const noexcept {
    return partial_open_failure_;
}

const std::string& CaptureSession::last_open_error_text() const noexcept {
    return last_open_error_text_;
}

bool CaptureSession::attach_source_capture(const std::filesystem::path& path) {
    if (!has_loaded_state_) {
        return false;
    }

    if (!validate_capture_source(source_info_, path)) {
        return false;
    }

    capture_path_ = path;
    source_capture_path_ = path;
    source_info_.capture_path = path;
    selected_flow_full_packet_cache_.reset();
    selected_flow_packet_cache_.reset();
    selected_flow_tcp_prefix_context_.reset();
    selected_flow_stream_context_.reset();
    quic_initial_connection_id_cache_.clear();
    selected_flow_tcp_payload_suppression_.reset();
    return true;
}

void CaptureSession::clear_source_capture_attachment() noexcept {
    capture_path_.clear();
    selected_flow_full_packet_cache_.reset();
    selected_flow_packet_cache_.reset();
    selected_flow_tcp_prefix_context_.reset();
    selected_flow_stream_context_.reset();
    quic_initial_connection_id_cache_.clear();
    selected_flow_tcp_payload_suppression_.reset();
}

const std::filesystem::path& CaptureSession::capture_path() const noexcept {
    return source_capture_path_;
}

const std::filesystem::path& CaptureSession::attached_source_capture_path() const noexcept {
    return capture_path_;
}

const std::filesystem::path& CaptureSession::expected_source_capture_path() const noexcept {
    return source_capture_path_;
}

const std::filesystem::path& CaptureSession::input_path() const noexcept {
    return input_path_;
}

std::uint64_t CaptureSession::input_file_size() const noexcept {
    return input_file_size_;
}

const CaptureSourceInfo& CaptureSession::source_info() const noexcept {
    return source_info_;
}

const CaptureSummary& CaptureSession::summary() const noexcept {
    return state_.summary;
}

const CapturePacketStatistics& CaptureSession::packet_statistics() const noexcept {
    static const CapturePacketStatistics empty_statistics {};
    return has_capture() ? state_.packet_statistics : empty_statistics;
}

CapturePacketSizeStatistics CaptureSession::packet_size_statistics() const noexcept {
    return make_capture_packet_size_statistics(packet_statistics());
}

const CaptureGeneralStatistics& CaptureSession::general_statistics() const {
    static const CaptureGeneralStatistics empty_statistics {};
    if (!has_capture()) {
        return empty_statistics;
    }
    if (uses_v16_storage()) {
        return v16_storage_->general_statistics;
    }

    if (!general_statistics_cache_.has_value()) {
        general_statistics_cache_ = session_detail::build_capture_general_statistics(
            listed_connections(),
            kCaptureGeneralStatisticsTopSummaryCapacity
        );
    }

    return *general_statistics_cache_;
}

CaptureProtocolSummary CaptureSession::protocol_summary() const noexcept {
    return session_detail::project_protocol_summary(general_statistics(), analysis_settings_.use_possible_tls_quic);
}

FlowPacketCountHistogram CaptureSession::flow_packet_count_histogram() const {
    if (!has_capture()) {
        return {};
    }

    return general_statistics().flow_packet_count_histogram;
}

FlowDurationHistogram CaptureSession::flow_duration_histogram() const {
    if (!has_capture()) {
        return {};
    }

    return general_statistics().flow_duration_histogram;
}

FlowOriginalByteSizeHistogram CaptureSession::flow_original_byte_size_histogram() const {
    if (!has_capture()) {
        return {};
    }

    return general_statistics().flow_original_byte_size_histogram;
}

CaptureFlowCharacteristicsStatistics CaptureSession::flow_characteristics_statistics() const {
    if (!has_capture()) {
        return {};
    }

    return general_statistics().flow_characteristics;
}

FlowDirectionDistributionStatistics CaptureSession::packet_direction_distribution_statistics() const {
    if (!has_capture()) {
        return {};
    }

    return general_statistics().packet_direction_distribution;
}

FlowDirectionDistributionStatistics CaptureSession::original_byte_direction_distribution_statistics() const {
    if (!has_capture()) {
        return {};
    }

    return general_statistics().original_byte_direction_distribution;
}

CaptureTcpFlagStatistics CaptureSession::tcp_flag_statistics() const {
    if (!has_capture()) {
        return {};
    }

    return general_statistics().tcp_flags;
}

CaptureProtocolPathSummary CaptureSession::protocol_path_summary(const ProtocolPathStatisticsMode mode) const {
    const auto cache_index = static_cast<std::size_t>(mode);
    if (cache_index < protocol_path_summary_cache_.size() && protocol_path_summary_cache_[cache_index].has_value()) {
        return *protocol_path_summary_cache_[cache_index];
    }

    auto summary = uses_v16_storage()
        ? (mode == ProtocolPathStatisticsMode::identity_tree_ip_context
            ? session_detail::build_protocol_path_summary_with_ip_context(
                v16_storage_->fast_statistics_tier.protocol_path_registry,
                v16_storage_->fast_statistics_tier.non_terminal_ip_context_registry,
                v16_storage_->fast_statistics_tier.capture_import_settings,
                v16_storage_->fast_statistics_tier.capture_statistics_snapshot.total_packet_count,
                v16_storage_->flows)
            : session_detail::build_protocol_path_summary_from_display_statistics(
                v16_storage_->fast_statistics_tier.protocol_path_registry,
                v16_storage_->fast_statistics_tier.protocol_path_display_statistics,
                v16_storage_->fast_statistics_tier.capture_statistics_snapshot.total_flow_count,
                v16_storage_->fast_statistics_tier.capture_statistics_snapshot.total_packet_count,
                v16_storage_->fast_statistics_tier.capture_statistics_snapshot.total_original_bytes,
                mode))
        : session_detail::build_protocol_path_summary(state_, listed_connections(), mode);
    if (cache_index < protocol_path_summary_cache_.size()) {
        protocol_path_summary_cache_[cache_index] = summary;
    }
    return summary;
}

std::vector<FlowIndex> CaptureSession::protocol_path_summary_flow_indices(
    const ProtocolPathStatisticsMode mode,
    const std::uint64_t node_id
) const {
    if (node_id == kInvalidProtocolPathStatisticsNodeId) {
        return {};
    }

    const auto cache_index = static_cast<std::size_t>(mode);
    if (uses_v16_storage() && mode != ProtocolPathStatisticsMode::identity_tree_ip_context) {
        const auto summary = protocol_path_summary(mode);
        const auto row_it = std::find_if(summary.rows.begin(), summary.rows.end(), [&](const ProtocolPathStatisticsRow& row) {
            return row.node_id == node_id;
        });
        if (row_it == summary.rows.end()) {
            return {};
        }

        std::vector<FlowIndex> flow_indices {};
        const auto& registry = v16_storage_->fast_statistics_tier.protocol_path_registry;
        for (const auto& membership_row : v16_storage_->metadata.protocol_path_membership) {
            const auto* terminal_path = registry.find(membership_row.protocol_path_id);
            if (terminal_path == nullptr || !terminal_path_belongs_to_summary_row(mode, *row_it, *terminal_path)) {
                continue;
            }
            flow_indices.reserve(flow_indices.size() + membership_row.canonical_connection_ordinals.size());
            for (const auto ordinal : membership_row.canonical_connection_ordinals) {
                if (ordinal < v16_storage_->flows.size()) {
                    flow_indices.push_back(static_cast<FlowIndex>(ordinal));
                }
            }
        }
        std::sort(flow_indices.begin(), flow_indices.end());
        flow_indices.erase(std::unique(flow_indices.begin(), flow_indices.end()), flow_indices.end());
        return flow_indices;
    }

    if (cache_index < protocol_path_summary_cache_.size() && !protocol_path_summary_cache_[cache_index].has_value()) {
        (void)protocol_path_summary(mode);
    }
    if (cache_index >= protocol_path_summary_cache_.size() || !protocol_path_summary_cache_[cache_index].has_value()) {
        return {};
    }

    const auto& summary = *protocol_path_summary_cache_[cache_index];
    if (mode == ProtocolPathStatisticsMode::identity_tree_ip_context) {
        if (uses_v16_storage()) {
            return session_detail::resolve_protocol_path_summary_flow_indices_with_ip_context(
                summary, node_id,
                v16_storage_->fast_statistics_tier.protocol_path_registry,
                v16_storage_->fast_statistics_tier.non_terminal_ip_context_registry,
                v16_storage_->flows);
        }
        return session_detail::resolve_protocol_path_summary_flow_indices_with_ip_context(
            summary, node_id, state_.protocol_path_registry,
            state_.non_terminal_ip_context_registry, listed_connections());
    }

    const auto membership_index = static_cast<std::size_t>(node_id);
    if (membership_index >= summary.node_membership_ranges.size()) {
        return {};
    }

    const auto membership = summary.node_membership_ranges[membership_index];
    if (membership.count == 0U) {
        return {};
    }
    if (membership.offset > summary.flow_index_pool.size() ||
        membership.count > summary.flow_index_pool.size() - membership.offset) {
        return {};
    }

    return {
        summary.flow_index_pool.begin() + static_cast<std::ptrdiff_t>(membership.offset),
        summary.flow_index_pool.begin() + static_cast<std::ptrdiff_t>(membership.offset + membership.count)
    };
}

void CaptureSession::clear_runtime_caches_after_transfer() noexcept {
    selected_flow_full_packet_cache_.reset();
    selected_flow_packet_cache_.reset();
    selected_flow_tcp_prefix_context_.reset();
    selected_flow_stream_context_.reset();
    listed_connections_cache_.reset();
    general_statistics_cache_.reset();
    protocol_path_summary_cache_.fill(std::nullopt);
    quic_initial_connection_id_cache_.clear();
    selected_flow_tcp_payload_suppression_.reset();
    selected_flow_stream_context_generation_ = 0U;
}

void CaptureSession::set_analysis_settings(const AnalysisSettings& settings) noexcept {
    if (analysis_settings_.http_use_path_as_service_hint != settings.http_use_path_as_service_hint ||
        analysis_settings_.use_possible_tls_quic != settings.use_possible_tls_quic) {
        selected_flow_stream_context_.reset();
    }
    analysis_settings_ = settings;
}

CaptureQuicTlsSummary CaptureSession::quic_tls_summary() const noexcept {
    return general_statistics().quic_tls_summary;
}

QuicRecognitionStats CaptureSession::quic_recognition_stats() const noexcept {
    return quic_tls_summary().quic;
}

TlsRecognitionStats CaptureSession::tls_recognition_stats() const noexcept {
    return quic_tls_summary().tls;
}

CaptureTopSummary CaptureSession::top_summary(const std::size_t limit) const {
    if (!has_capture()) {
        return {};
    }
    if (uses_v16_storage()) {
        return session_detail::slice_top_summary(v16_storage_->general_statistics.top_summary, limit);
    }
    if (limit <= kCaptureGeneralStatisticsTopSummaryCapacity) {
        return session_detail::slice_top_summary(general_statistics().top_summary, limit);
    }
    return session_detail::build_capture_general_statistics(listed_connections(), limit).top_summary;
}

std::vector<std::uint8_t> CaptureSession::read_packet_data(const PacketRef& packet) const {
    if (!has_source_capture()) {
        return {};
    }

    if (const auto* cached_bytes = find_selected_flow_full_packet_cache_bytes(packet.packet_index);
        cached_bytes != nullptr) {
        return *cached_bytes;
    }

    CaptureFilePacketReader reader {capture_path_};
    if (!reader.is_open()) {
        return {};
    }

    return reader.read_packet_data(packet);
}

std::vector<std::uint8_t> CaptureSession::read_transport_payload_direct(const PacketRef& packet) const {
    const auto packet_bytes = read_packet_data(packet);
    if (packet_bytes.empty()) {
        return {};
    }

    PacketPayloadService payload_service {};
    return payload_service.extract_transport_payload(packet_bytes, packet.data_link_type);
}

std::vector<std::uint8_t> CaptureSession::read_transport_payload_terminal(const PacketRef& packet) const {
    const auto packet_bytes = read_packet_data(packet);
    if (packet_bytes.empty()) {
        return {};
    }

    PacketPayloadService payload_service {};
    return extract_runtime_terminal_transport_payload(
        payload_service,
        packet,
        std::span<const std::uint8_t>(packet_bytes.data(), packet_bytes.size())
    );
}

void CaptureSession::prepare_selected_flow_full_packet_cache(
    const std::size_t flow_index,
    const std::span<const PacketRef> packets
) const {
    if (!has_source_capture() || packets.empty()) {
        selected_flow_full_packet_cache_.reset();
        return;
    }

    if (!selected_flow_full_packet_cache_.has_value() || selected_flow_full_packet_cache_->flow_index != flow_index) {
        SelectedFlowFullPacketCache cache {};
        cache.flow_index = flow_index;
        selected_flow_full_packet_cache_ = std::move(cache);
    }

    auto& cache = *selected_flow_full_packet_cache_;

    std::vector<PacketRef> missing_packets {};
    missing_packets.reserve(packets.size());
    std::set<std::uint64_t> queued_packet_indices {};
    for (const auto& packet : packets) {
        if (!queued_packet_indices.insert(packet.packet_index).second) {
            continue;
        }
        if (cache.packet_bytes_by_packet_index.contains(packet.packet_index)) {
            continue;
        }
        missing_packets.push_back(packet);
    }

    if (missing_packets.empty()) {
        return;
    }

    std::sort(missing_packets.begin(), missing_packets.end(), [](const PacketRef& left, const PacketRef& right) {
        if (left.byte_offset != right.byte_offset) {
            return left.byte_offset < right.byte_offset;
        }
        return left.packet_index < right.packet_index;
    });

    CaptureFilePacketReader reader {capture_path_};
    if (!reader.is_open()) {
        return;
    }

    for (const auto& packet : missing_packets) {
        if (cache.packet_bytes_by_packet_index.contains(packet.packet_index)) {
            continue;
        }

        const auto remaining_budget = kSelectedFlowFullPacketCacheMaxBytes - std::min(
            cache.total_cached_bytes,
            kSelectedFlowFullPacketCacheMaxBytes
        );
        if (remaining_budget == 0U) {
            cache.limit_reached = true;
            break;
        }
        if (static_cast<std::size_t>(packet.captured_length) > remaining_budget) {
            cache.limit_reached = true;
            continue;
        }

        std::vector<std::uint8_t> packet_bytes {};
        if (!reader.read_packet_data(packet, packet_bytes)) {
            continue;
        }

        cache.total_cached_bytes += packet_bytes.size();
        cache.packet_bytes_by_packet_index.insert_or_assign(packet.packet_index, std::move(packet_bytes));
    }

}

const std::vector<std::uint8_t>* CaptureSession::find_selected_flow_full_packet_cache_bytes(
    const std::uint64_t packet_index
) const noexcept {
    if (!selected_flow_full_packet_cache_.has_value()) {
        return nullptr;
    }

    const auto it = selected_flow_full_packet_cache_->packet_bytes_by_packet_index.find(packet_index);
    if (it == selected_flow_full_packet_cache_->packet_bytes_by_packet_index.end()) {
        return nullptr;
    }

    return &it->second;
}

const CaptureSession::SelectedFlowPacketCacheEntry* CaptureSession::find_selected_flow_packet_cache_entry(
    const std::size_t flow_index,
    const std::uint64_t packet_index
) const noexcept {
    if (!selected_flow_packet_cache_.has_value() || selected_flow_packet_cache_->flow_index != flow_index) {
        return nullptr;
    }

    const auto it = selected_flow_packet_cache_->entry_index_by_packet_index.find(packet_index);
    if (it == selected_flow_packet_cache_->entry_index_by_packet_index.end() ||
        it->second >= selected_flow_packet_cache_->entries.size()) {
        return nullptr;
    }

    return &selected_flow_packet_cache_->entries[it->second];
}

const std::vector<session_detail::ListedConnectionRef>& CaptureSession::listed_connections(bool* cache_hit) const {
    if (listed_connections_cache_.has_value()) {
        if (cache_hit != nullptr) {
            *cache_hit = true;
        }
        return *listed_connections_cache_;
    }

    if (cache_hit != nullptr) {
        *cache_hit = false;
    }
    listed_connections_cache_ = session_detail::list_connections(state_);
    return *listed_connections_cache_;
}

CaptureSession::SelectedFlowTcpPrefixResolution CaptureSession::prepare_selected_flow_tcp_prefix_context(
    const std::size_t flow_index,
    const std::size_t max_packets_to_scan
) const {
    SelectedFlowTcpPrefixResolution resolution {};
    resolution.result = "invalid";

    if (!has_source_capture()) {
        selected_flow_tcp_prefix_context_.reset();
        resolution.result = "no-source";
        return resolution;
    }

    if (max_packets_to_scan == 0U) {
        selected_flow_tcp_prefix_context_.reset();
        resolution.result = "empty-prefix";
        return resolution;
    }

    if (selected_flow_tcp_prefix_context_.has_value() &&
        selected_flow_tcp_prefix_context_->flow_index == flow_index &&
        selected_flow_tcp_prefix_context_->prepared_packet_window_count >= max_packets_to_scan) {
        resolution.context = &*selected_flow_tcp_prefix_context_;
        resolution.result = "ok";
        resolution.reused_existing_context = true;
        return resolution;
    }

    bool listed_connections_cache_hit = false;
    const auto flow_metadata = selected_flow_metadata(flow_index, &listed_connections_cache_hit);
    resolution.listed_connections_cache_hit = listed_connections_cache_hit;
    resolution.listed_connections_called = !uses_v16_storage() && !listed_connections_cache_hit;
    if (!flow_metadata.has_value()) {
        selected_flow_tcp_prefix_context_.reset();
        resolution.result = "invalid-flow-index";
        return resolution;
    }

    if (flow_metadata->protocol != ProtocolId::tcp) {
        selected_flow_tcp_prefix_context_.reset();
        resolution.result = "non-tcp";
        return resolution;
    }

    auto packet_source = make_selected_flow_packet_access_source_for_flow(flow_index);
    if (!packet_source) {
        selected_flow_tcp_prefix_context_.reset();
        resolution.result = "invalid-flow-index";
        return resolution;
    }

    SelectedFlowTcpPrefixContext context {};
    context.flow_index = flow_index;
    context.prepared_packet_window_count = max_packets_to_scan;
    context.family = flow_metadata->family;

    auto prefix_window = load_selected_flow_packet_prefix_window(
        *packet_source,
        max_packets_to_scan
    );
    context.prefix_count_a = prefix_window.packets_a.size();
    context.prefix_count_b = prefix_window.packets_b.size();
    context.prefix_packets_a = std::move(prefix_window.packets_a);
    context.prefix_packets_b = std::move(prefix_window.packets_b);
    context.ordered_prefix_packets.reserve(prefix_window.merged_packets.size());
    for (const auto& packet : prefix_window.merged_packets) {
        context.ordered_prefix_packets.push_back(SelectedFlowTcpPrefixWindowPacket {
            .packet = packet.packet,
            .direction = packet.direction,
            .flow_local_packet_number = packet.flow_local_packet_number,
        });
    }

    if (context.prefix_count_a + context.prefix_count_b == 0U || context.ordered_prefix_packets.empty()) {
        selected_flow_tcp_prefix_context_.reset();
        resolution.result = "empty-prefix";
        return resolution;
    }

    std::vector<PacketRef> ordered_prefix_packet_refs {};
    ordered_prefix_packet_refs.reserve(context.ordered_prefix_packets.size());
    for (const auto& window_packet : context.ordered_prefix_packets) {
        ordered_prefix_packet_refs.push_back(window_packet.packet);
    }

    const auto prefix_metadata = derive_transient_packet_metadata_batch(flow_index, ordered_prefix_packet_refs);
    for (std::size_t index = 0; index < context.ordered_prefix_packets.size() && index < prefix_metadata.size(); ++index) {
        context.ordered_prefix_packets[index].metadata = prefix_metadata[index];
        if (prefix_metadata[index].captured_transport_payload_length.value_or(0U) > 0U &&
            !prefix_metadata[index].is_ip_fragmented.value_or(false)) {
            ++context.payload_packet_count;
        }
    }

    if (context.payload_packet_count == 0U) {
        selected_flow_tcp_prefix_context_.reset();
        resolution.result = "no-visible-tcp-payload";
        return resolution;
    }

    selected_flow_tcp_prefix_context_ = std::move(context);
    resolution.context = &*selected_flow_tcp_prefix_context_;
    resolution.result = "ok";
    return resolution;
}

std::vector<session_detail::TransientPacketDerivedMetadata> CaptureSession::derive_transient_packet_metadata_batch(
    const std::size_t flow_index,
    const std::span<const PacketRef> packets
) const {
    std::vector<session_detail::TransientPacketDerivedMetadata> metadata_by_packet(packets.size());
    if (!has_source_capture() || packets.empty()) {
        return metadata_by_packet;
    }

    prepare_selected_flow_full_packet_cache(flow_index, packets);

    std::vector<std::pair<std::size_t, PacketRef>> missing_packets {};
    missing_packets.reserve(packets.size());
    for (std::size_t index = 0; index < packets.size(); ++index) {
        if (const auto* cached_packet_bytes = find_selected_flow_full_packet_cache_bytes(packets[index].packet_index);
            cached_packet_bytes != nullptr) {
            metadata_by_packet[index] = session_detail::derive_transient_packet_metadata(
                std::span<const std::uint8_t>(cached_packet_bytes->data(), cached_packet_bytes->size()),
                packets[index]
            );
            continue;
        }

        missing_packets.push_back({index, packets[index]});
    }

    if (missing_packets.empty()) {
        return metadata_by_packet;
    }

    std::sort(missing_packets.begin(), missing_packets.end(), [](const auto& left, const auto& right) {
        if (left.second.byte_offset != right.second.byte_offset) {
            return left.second.byte_offset < right.second.byte_offset;
        }
        return left.second.packet_index < right.second.packet_index;
    });

    CaptureFilePacketReader reader {capture_path_};
    if (!reader.is_open()) {
        return metadata_by_packet;
    }

    for (const auto& [index, packet] : missing_packets) {
        std::vector<std::uint8_t> packet_bytes {};
        if (!reader.read_packet_data(packet, packet_bytes) || packet_bytes.empty()) {
            continue;
        }

        metadata_by_packet[index] = session_detail::derive_transient_packet_metadata(
            std::span<const std::uint8_t>(packet_bytes.data(), packet_bytes.size()),
            packet
        );
    }

    return metadata_by_packet;
}

void CaptureSession::enrich_flow_analysis_sequence_preview(
    const std::size_t flow_index,
    FlowAnalysisResult& result
) const {
    if (!has_source_capture() || result.sequence_preview_rows.empty()) {
        return;
    }

    if (!selected_flow_metadata(flow_index).has_value()) {
        return;
    }

    const auto preview_count = std::min(result.sequence_preview_rows.size(), result.sequence_preview_packets.size());
    if (preview_count == 0U) {
        return;
    }

    const auto preview_metadata = derive_transient_packet_metadata_batch(
        flow_index,
        std::span<const PacketRef>(result.sequence_preview_packets.data(), preview_count)
    );
    for (std::size_t index = 0; index < preview_count && index < preview_metadata.size(); ++index) {
        result.sequence_preview_rows[index].payload_length = preview_metadata[index].original_transport_payload_length;
    }
}

void CaptureSession::prepare_selected_flow_packet_cache(
    const std::size_t flow_index,
    const SelectedFlowTcpPrefixContext& context
) const {
    if (!has_source_capture() || context.ordered_prefix_packets.empty()) {
        selected_flow_full_packet_cache_.reset();
        selected_flow_packet_cache_.reset();
        return;
    }

    std::vector<PacketRef> prefix_packet_refs {};
    prefix_packet_refs.reserve(context.ordered_prefix_packets.size());
    for (const auto& window_packet : context.ordered_prefix_packets) {
        prefix_packet_refs.push_back(window_packet.packet);
    }
    prepare_selected_flow_full_packet_cache(flow_index, prefix_packet_refs);

    if (!selected_flow_packet_cache_.has_value() || selected_flow_packet_cache_->flow_index != flow_index) {
        SelectedFlowPacketCache cache {};
        cache.flow_index = flow_index;
        cache.bytes.reserve(std::min(kSelectedFlowPacketCacheMaxBytes, std::size_t {64U} * 1024U));
        selected_flow_packet_cache_ = std::move(cache);
    }

    auto& cache = *selected_flow_packet_cache_;
    if (cache.limit_reached || cache.cached_packet_window_count >= context.prepared_packet_window_count) {
        cache.window_fully_cached = !cache.limit_reached &&
            !cache.has_uncached_payload_entries &&
            cache.cached_packet_window_count >= context.prepared_packet_window_count;
        return;
    }

    PacketPayloadService payload_service {};
    CaptureFilePacketReader payload_reader {capture_path_};
    const auto read_terminal_payload = [&](const PacketRef& packet, const session_detail::TransientPacketDerivedMetadata& metadata) {
        const auto extract_payload = [&](const std::span<const std::uint8_t> packet_bytes) {
            return extract_runtime_terminal_transport_payload(
                payload_service,
                packet,
                packet_bytes,
                metadata.terminal_transport_payload_bounds
            );
        };

        if (const auto* cached_packet_bytes = find_selected_flow_full_packet_cache_bytes(packet.packet_index);
            cached_packet_bytes != nullptr) {
            return extract_payload(std::span<const std::uint8_t>(cached_packet_bytes->data(), cached_packet_bytes->size()));
        }

        std::vector<std::uint8_t> packet_bytes {};
        if (!payload_reader.is_open() || !payload_reader.read_packet_data(packet, packet_bytes) || packet_bytes.empty()) {
            return std::vector<std::uint8_t> {};
        }

        return extract_payload(std::span<const std::uint8_t>(packet_bytes.data(), packet_bytes.size()));
    };

    for (const auto& window_packet : context.ordered_prefix_packets) {
        if (cache.limit_reached) {
            break;
        }
        if (window_packet.flow_local_packet_number <= cache.cached_packet_window_count) {
            continue;
        }

        const auto& packet = window_packet.packet;
        const auto metadata = window_packet.metadata.value_or(session_detail::TransientPacketDerivedMetadata {});
        auto payload_plan = plan_selected_flow_payload_caching(metadata);
        auto payload_bytes = payload_plan.requires_payload_read
            ? read_terminal_payload(packet, metadata)
            : std::vector<std::uint8_t> {};
        finalize_selected_flow_payload_caching_plan(payload_plan, metadata, payload_bytes);
        if (!payload_plan.payload_cached) {
            cache.has_uncached_payload_entries = true;
            payload_bytes.clear();
        }

        const auto additional_bytes = payload_bytes.size();
        if (cache.bytes.size() + additional_bytes > kSelectedFlowPacketCacheMaxBytes) {
            cache.limit_reached = true;
            cache.window_fully_cached = false;
            break;
        }

        const auto cache_offset = cache.bytes.size();
        cache.bytes.insert(cache.bytes.end(), payload_bytes.begin(), payload_bytes.end());

        cache.entry_index_by_packet_index.insert_or_assign(packet.packet_index, cache.entries.size());
        cache.entries.push_back(SelectedFlowPacketCacheEntry {
            .flow_local_packet_number = window_packet.flow_local_packet_number,
            .packet = packet,
            .packet_index = packet.packet_index,
            .direction = window_packet.direction,
            .cache_offset = cache_offset,
            .cache_length = additional_bytes,
            .payload_length = static_cast<std::uint32_t>(payload_plan.cached_payload_length),
            .payload_cached = payload_plan.payload_cached,
            .metadata = metadata,
        });

        cache.cached_packet_window_count = static_cast<std::size_t>(window_packet.flow_local_packet_number);
    }

    cache.window_fully_cached = !cache.limit_reached &&
        !cache.has_uncached_payload_entries &&
        cache.cached_packet_window_count >= context.prepared_packet_window_count;
}

void CaptureSession::prepare_selected_flow_packet_cache(
    const std::size_t flow_index,
    const std::size_t max_packets_to_scan
) const {
    if (!has_source_capture() || max_packets_to_scan == 0U) {
        selected_flow_full_packet_cache_.reset();
        selected_flow_packet_cache_.reset();
        return;
    }

    auto packet_source = make_selected_flow_packet_access_source_for_flow(flow_index);
    if (!packet_source) {
        selected_flow_full_packet_cache_.reset();
        selected_flow_packet_cache_.reset();
        return;
    }
    const auto prefix_packets = load_selected_flow_packet_prefix_window(
        *packet_source,
        max_packets_to_scan
    ).merged_packets;
    std::vector<PacketRef> prefix_packet_refs {};
    prefix_packet_refs.reserve(prefix_packets.size());
    for (const auto& window_packet : prefix_packets) {
        prefix_packet_refs.push_back(window_packet.packet);
    }
    prepare_selected_flow_full_packet_cache(flow_index, prefix_packet_refs);

    const auto flow_metadata = selected_flow_metadata(flow_index);
    if (!flow_metadata.has_value()) {
        selected_flow_packet_cache_.reset();
        return;
    }
    const auto flow_protocol = protocol_id(*flow_metadata);
    if (flow_protocol != ProtocolId::tcp && flow_protocol != ProtocolId::udp) {
        selected_flow_packet_cache_.reset();
        return;
    }

    if (!selected_flow_packet_cache_.has_value() || selected_flow_packet_cache_->flow_index != flow_index) {
        SelectedFlowPacketCache cache {};
        cache.flow_index = flow_index;
        cache.bytes.reserve(std::min(kSelectedFlowPacketCacheMaxBytes, std::size_t {64U} * 1024U));
        selected_flow_packet_cache_ = std::move(cache);
    }

    auto& cache = *selected_flow_packet_cache_;
    if (cache.limit_reached || cache.cached_packet_window_count >= max_packets_to_scan) {
        cache.window_fully_cached = !cache.limit_reached &&
            !cache.has_uncached_payload_entries &&
            cache.cached_packet_window_count >= max_packets_to_scan;
        return;
    }

    const auto prefix_metadata = derive_transient_packet_metadata_batch(
        flow_index,
        std::span<const PacketRef>(prefix_packet_refs.data(), prefix_packet_refs.size())
    );
    PacketPayloadService payload_service {};
    CaptureFilePacketReader payload_reader {capture_path_};
    const auto read_terminal_payload = [&](const PacketRef& packet, const session_detail::TransientPacketDerivedMetadata& metadata) {
        const auto extract_payload = [&](const std::span<const std::uint8_t> packet_bytes) {
            return extract_runtime_terminal_transport_payload(
                payload_service,
                packet,
                packet_bytes,
                metadata.terminal_transport_payload_bounds
            );
        };

        if (const auto* cached_packet_bytes = find_selected_flow_full_packet_cache_bytes(packet.packet_index);
            cached_packet_bytes != nullptr) {
            return extract_payload(std::span<const std::uint8_t>(cached_packet_bytes->data(), cached_packet_bytes->size()));
        }

        std::vector<std::uint8_t> packet_bytes {};
        if (!payload_reader.is_open() || !payload_reader.read_packet_data(packet, packet_bytes) || packet_bytes.empty()) {
            return std::vector<std::uint8_t> {};
        }

        return extract_payload(std::span<const std::uint8_t>(packet_bytes.data(), packet_bytes.size()));
    };

    for (std::size_t index = 0; index < prefix_packets.size(); ++index) {
        const auto& window_packet = prefix_packets[index];
        if (cache.limit_reached) {
            break;
        }
        if (window_packet.flow_local_packet_number <= cache.cached_packet_window_count) {
            continue;
        }

        const auto& packet = window_packet.packet;
        const auto direction = window_packet.direction;
        const auto metadata = index < prefix_metadata.size()
            ? prefix_metadata[index]
            : session_detail::TransientPacketDerivedMetadata {};
        auto payload_plan = plan_selected_flow_payload_caching(metadata);
        auto payload_bytes = payload_plan.requires_payload_read
            ? read_terminal_payload(packet, metadata)
            : std::vector<std::uint8_t> {};
        finalize_selected_flow_payload_caching_plan(payload_plan, metadata, payload_bytes);
        if (!payload_plan.payload_cached) {
            cache.has_uncached_payload_entries = true;
            payload_bytes.clear();
        }

        const auto additional_bytes = payload_bytes.size();
        if (cache.bytes.size() + additional_bytes > kSelectedFlowPacketCacheMaxBytes) {
            cache.limit_reached = true;
            cache.window_fully_cached = false;
            break;
        }

        const auto cache_offset = cache.bytes.size();
        cache.bytes.insert(cache.bytes.end(), payload_bytes.begin(), payload_bytes.end());

        cache.entry_index_by_packet_index.insert_or_assign(packet.packet_index, cache.entries.size());
        cache.entries.push_back(SelectedFlowPacketCacheEntry {
            .flow_local_packet_number = window_packet.flow_local_packet_number,
            .packet = packet,
            .packet_index = packet.packet_index,
            .direction = direction,
            .cache_offset = cache_offset,
            .cache_length = additional_bytes,
            .payload_length = static_cast<std::uint32_t>(payload_plan.cached_payload_length),
            .payload_cached = payload_plan.payload_cached,
            .metadata = metadata,
        });

        cache.cached_packet_window_count = static_cast<std::size_t>(window_packet.flow_local_packet_number);
    }

    cache.window_fully_cached = !cache.limit_reached &&
        !cache.has_uncached_payload_entries &&
        cache.cached_packet_window_count >= max_packets_to_scan;

}

void CaptureSession::clear_selected_flow_packet_cache() noexcept {
    selected_flow_full_packet_cache_.reset();
    selected_flow_packet_cache_.reset();
    selected_flow_tcp_prefix_context_.reset();
    quic_initial_connection_id_cache_.clear();
    clear_selected_flow_stream_context();
}

void CaptureSession::clear_selected_flow_stream_context() const noexcept {
    selected_flow_stream_context_.reset();
}

CaptureSession::SelectedFlowStreamSettingsSignature
CaptureSession::current_selected_flow_stream_settings_signature() const noexcept {
    return SelectedFlowStreamSettingsSignature {
        .http_use_path_as_service_hint = analysis_settings_.http_use_path_as_service_hint,
        .use_possible_tls_quic = analysis_settings_.use_possible_tls_quic,
        .source_capture_accessible = source_capture_accessible(),
    };
}

CaptureSession::SelectedFlowStreamSuppressionSignature
CaptureSession::current_selected_flow_stream_suppression_signature(const std::size_t flow_index) const noexcept {
    if (!selected_flow_tcp_payload_suppression_.has_value() ||
        selected_flow_tcp_payload_suppression_->flow_index != flow_index) {
        return {};
    }

    constexpr std::uint64_t kFnvOffset = 1469598103934665603ULL;
    constexpr std::uint64_t kFnvPrime = 1099511628211ULL;
    auto fingerprint = kFnvOffset;
    const auto mix = [&](const std::uint64_t value) {
        fingerprint ^= value;
        fingerprint *= kFnvPrime;
    };

    const auto& suppression = *selected_flow_tcp_payload_suppression_;
    mix(static_cast<std::uint64_t>(suppression.packet_contributions.size()));
    mix(suppression.gap_state_a_to_b.tainted_by_gap ? 1U : 0U);
    mix(suppression.gap_state_a_to_b.first_gap_packet_index);
    mix(suppression.gap_state_b_to_a.tainted_by_gap ? 1U : 0U);
    mix(suppression.gap_state_b_to_a.first_gap_packet_index);
    for (const auto& [packet_index, contribution] : suppression.packet_contributions) {
        mix(packet_index);
        mix(contribution.suppress_entire_packet ? 1U : 0U);
        mix(static_cast<std::uint64_t>(contribution.trim_prefix_bytes));
    }

    return SelectedFlowStreamSuppressionSignature {
        .active = true,
        .flow_index = flow_index,
        .fingerprint = fingerprint,
    };
}

std::optional<SelectedFlowPacketCacheInfo> CaptureSession::selected_flow_packet_cache_info() const noexcept {
    if (!selected_flow_packet_cache_.has_value()) {
        return std::nullopt;
    }

    const auto& cache = *selected_flow_packet_cache_;
    return SelectedFlowPacketCacheInfo {
        .flow_index = cache.flow_index,
        .cached_packet_window_count = cache.cached_packet_window_count,
        .cached_packet_contribution_count = cache.entries.size(),
        .total_cached_bytes = cache.bytes.size(),
        .limit_reached = cache.limit_reached,
        .window_fully_cached = cache.window_fully_cached,
    };
}

std::optional<session_detail::TransientPacketDerivedMetadata> CaptureSession::selected_flow_cached_packet_metadata(
    const std::size_t flow_index,
    const std::uint64_t packet_index
) const noexcept {
    const auto* entry = find_selected_flow_packet_cache_entry(flow_index, packet_index);
    if (entry == nullptr) {
        return std::nullopt;
    }

    return entry->metadata;
}

std::optional<SelectedFlowStreamContextInfo> CaptureSession::selected_flow_stream_context_info() const noexcept {
    if (!selected_flow_stream_context_.has_value()) {
        return std::nullopt;
    }

    const auto& context = *selected_flow_stream_context_;
    const auto provisional_row_count =
        context.rows.size() > context.committed_stable_row_count
            ? context.rows.size() - context.committed_stable_row_count
            : 0U;
    bool has_window_incomplete_suffix = false;
    for (std::size_t index = context.committed_stable_row_count; index < context.stability_codes.size(); ++index) {
        if (decode_stream_stability(context.stability_codes[index]) == StreamMaterializationStability::window_incomplete) {
            has_window_incomplete_suffix = true;
            break;
        }
    }
    return SelectedFlowStreamContextInfo {
        .flow_index = context.flow_index,
        .total_flow_packet_count = context.total_flow_packet_count,
        .materialized_packet_window_count = context.materialized_packet_window_count,
        .materialized_cumulative_item_limit = context.materialized_cumulative_item_limit,
        .materialized_row_count = context.rows.size(),
        .committed_stable_row_count = context.committed_stable_row_count,
        .provisional_row_count = provisional_row_count,
        .provisional_suffix_begin_row_number = provisional_row_count == 0U
            ? 0U
            : context.committed_stable_row_count + 1U,
        .has_window_incomplete_suffix = has_window_incomplete_suffix,
        .has_pagination_lookahead = context.has_pagination_lookahead,
        .valid = context.valid,
        .generation = context.generation,
    };
}

bool CaptureSession::selected_flow_packet_cache_limit_reached() const noexcept {
    return selected_flow_packet_cache_.has_value() && selected_flow_packet_cache_->limit_reached;
}

std::optional<std::uint64_t> CaptureSession::selected_flow_cached_packet_number(
    const std::size_t flow_index,
    const std::uint64_t packet_index
) const noexcept {
    if (const auto* entry = find_selected_flow_packet_cache_entry(flow_index, packet_index); entry != nullptr) {
        return entry->flow_local_packet_number;
    }

    return std::nullopt;
}

std::optional<PacketRef> CaptureSession::selected_flow_cached_packet_at(
    const std::size_t flow_index,
    const std::uint64_t flow_packet_index
) const noexcept {
    if (!selected_flow_packet_cache_.has_value() || selected_flow_packet_cache_->flow_index != flow_index) {
        return std::nullopt;
    }

    if (flow_packet_index == 0U ||
        flow_packet_index > static_cast<std::uint64_t>(selected_flow_packet_cache_->cached_packet_window_count) ||
        flow_packet_index > static_cast<std::uint64_t>(selected_flow_packet_cache_->entries.size())) {
        return std::nullopt;
    }

    const auto& entry = selected_flow_packet_cache_->entries[static_cast<std::size_t>(flow_packet_index - 1U)];
    if (entry.flow_local_packet_number != flow_packet_index) {
        return std::nullopt;
    }

    return entry.packet;
}

std::vector<std::uint8_t> CaptureSession::read_selected_flow_transport_payload(
    const std::size_t flow_index,
    const PacketRef& packet
) const {
    if (const auto* entry = find_selected_flow_packet_cache_entry(flow_index, packet.packet_index); entry != nullptr) {
        if (entry->metadata.is_ip_fragmented.value_or(false)) {
            return {};
        }

        if (entry->payload_cached) {
            const auto begin = selected_flow_packet_cache_->bytes.begin() + static_cast<std::ptrdiff_t>(entry->cache_offset);
            const auto end = begin + static_cast<std::ptrdiff_t>(entry->cache_length);
            return std::vector<std::uint8_t>(begin, end);
        }

        return read_transport_payload_terminal(packet);
    }

    return read_transport_payload_terminal(packet);
}

std::vector<std::uint8_t> CaptureSession::read_selected_flow_transport_payload_prefix(
    const std::size_t flow_index,
    const PacketRef& packet,
    const std::size_t max_bytes
) const {
    return read_selected_flow_transport_payload_slice(flow_index, packet, 0U, max_bytes);
}

std::vector<std::uint8_t> CaptureSession::read_selected_flow_transport_payload_slice(
    const std::size_t flow_index,
    const PacketRef& packet,
    const std::size_t payload_offset,
    const std::size_t max_bytes
) const {
    if (max_bytes == 0U) {
        return {};
    }

    if (const auto* entry = find_selected_flow_packet_cache_entry(flow_index, packet.packet_index); entry != nullptr) {
        if (entry->metadata.is_ip_fragmented.value_or(false)) {
            return {};
        }

        if (entry->payload_cached) {
            if (payload_offset >= entry->cache_length) {
                return {};
            }

            const auto slice_length = std::min(entry->cache_length - payload_offset, max_bytes);
            const auto begin = selected_flow_packet_cache_->bytes.begin()
                + static_cast<std::ptrdiff_t>(entry->cache_offset + payload_offset);
            const auto end = begin + static_cast<std::ptrdiff_t>(slice_length);
            return std::vector<std::uint8_t>(begin, end);
        }

        auto payload = read_transport_payload_terminal(packet);
        if (payload_offset >= payload.size()) {
            return {};
        }
        if (payload_offset != 0U) {
            payload.erase(payload.begin(), payload.begin() + static_cast<std::ptrdiff_t>(payload_offset));
        }
        if (payload.size() > max_bytes) {
            payload.resize(max_bytes);
        }
        return payload;
    }

    auto payload = read_transport_payload_terminal(packet);
    if (payload_offset >= payload.size()) {
        return {};
    }
    if (payload_offset != 0U) {
        payload.erase(payload.begin(), payload.begin() + static_cast<std::ptrdiff_t>(payload_offset));
    }
    if (payload.size() > max_bytes) {
        payload.resize(max_bytes);
    }
    return payload;
}

std::optional<PacketDetails> CaptureSession::read_packet_details(const PacketRef& packet) const {
    const auto bytes = read_packet_data(packet);
    return read_packet_details(packet, std::span<const std::uint8_t>(bytes.data(), bytes.size()));
}

std::optional<PacketDetails> CaptureSession::read_packet_details(
    const PacketRef& packet,
    const std::span<const std::uint8_t> packet_bytes
) const {
    if (packet_bytes.empty()) {
        return std::nullopt;
    }

    PacketDetailsService service {};
    return service.decode_best_effort(packet_bytes, packet);
}

session_detail::FlowQueryResult CaptureSession::query_flows(const session_detail::FlowQuery& query) const {
    if (uses_v16_storage()) {
        return session_detail::query_flow_indices(v16_storage_->flows, analysis_settings_, query);
    }
    return session_detail::query_flow_indices(listed_connections(), analysis_settings_, query);
}

session_detail::AdvancedFlowQueryResult CaptureSession::query_advanced_flows(
    const session_detail::AdvancedFlowFilterSpec& filter_spec,
    const std::optional<std::vector<std::size_t>>& candidate_flow_indices,
    const std::optional<session_detail::FlowQuerySortSpec> sort,
    const std::optional<std::size_t> limit
) const {
    const auto compile_result = session_detail::compile_advanced_flow_filter(
        filter_spec,
        state_.protocol_path_registry,
        analysis_settings_
    );
    if (compile_result.status != session_detail::AdvancedFlowFilterCompileStatus::ok) {
        return session_detail::AdvancedFlowQueryResult {
            .status = session_detail::AdvancedFlowQueryStatus::invalid_advanced_filter,
            .compile_status = compile_result.status,
            .compile_issue = compile_result.issue,
        };
    }

    const auto candidate_span = candidate_flow_indices.has_value()
        ? std::optional<std::span<const std::size_t>> {
            std::span<const std::size_t>(candidate_flow_indices->data(), candidate_flow_indices->size())
        }
        : std::nullopt;
    const session_detail::AdvancedFlowFilterEvaluationContext evaluation_context {
        .non_terminal_ip_context_registry = uses_v16_storage()
            ? &v16_storage_->fast_statistics_tier.non_terminal_ip_context_registry
            : &state_.non_terminal_ip_context_registry,
        .non_terminal_ip_metadata = flow_grouping_ignores_non_terminal_ip_endpoints_
            ? session_detail::AdvancedFlowFilterNonTerminalIpMetadataAvailability::discarded_at_import
            : session_detail::AdvancedFlowFilterNonTerminalIpMetadataAvailability::available,
    };
    const auto filter_result = uses_v16_storage()
        ? session_detail::evaluate_advanced_flow_filter(v16_storage_->flows, compile_result.filter, candidate_span, evaluation_context)
        : session_detail::evaluate_advanced_flow_filter(listed_connections(), compile_result.filter, candidate_span, evaluation_context);
    if (filter_result.status == session_detail::AdvancedFlowFilterEvaluationStatus::invalid_candidate_index) {
        return session_detail::AdvancedFlowQueryResult {
            .status = session_detail::AdvancedFlowQueryStatus::invalid_flow_index,
            .invalid_flow_index = filter_result.invalid_candidate_index,
        };
    }
    if (filter_result.status == session_detail::AdvancedFlowFilterEvaluationStatus::non_terminal_ip_metadata_unavailable) {
        return session_detail::AdvancedFlowQueryResult {
            .status = session_detail::AdvancedFlowQueryStatus::non_terminal_ip_metadata_unavailable,
        };
    }
    if (filter_result.status == session_detail::AdvancedFlowFilterEvaluationStatus::missing_non_terminal_ip_context) {
        return session_detail::AdvancedFlowQueryResult {
            .status = session_detail::AdvancedFlowQueryStatus::missing_non_terminal_ip_context,
        };
    }

    const auto flow_query_result = query_flows(session_detail::FlowQuery {
        .selected_flow_indices = filter_result.matching_flow_indices,
        .text_filter = {},
        .sort = sort,
        .limit = limit,
    });
    switch (flow_query_result.status) {
    case session_detail::FlowQueryStatus::ok:
        return session_detail::AdvancedFlowQueryResult {
            .status = session_detail::AdvancedFlowQueryStatus::ok,
            .ordered_flow_indices = flow_query_result.ordered_flow_indices,
            .result_count_before_limit = flow_query_result.result_count_before_limit,
        };
    case session_detail::FlowQueryStatus::invalid_flow_index:
        return session_detail::AdvancedFlowQueryResult {
            .status = session_detail::AdvancedFlowQueryStatus::invalid_flow_index,
            .invalid_flow_index = flow_query_result.invalid_flow_index,
        };
    case session_detail::FlowQueryStatus::invalid_limit:
        return session_detail::AdvancedFlowQueryResult {
            .status = session_detail::AdvancedFlowQueryStatus::invalid_limit,
        };
    }

    return session_detail::AdvancedFlowQueryResult {};
}

std::string CaptureSession::protocol_path_compact_text(const ProtocolPathId protocol_path_id) const {
    return session_detail::protocol_path_compact_text(state_.protocol_path_registry, protocol_path_id);
}

std::optional<session_detail::SelectedPacketBytePresentation> CaptureSession::derive_selected_packet_byte_presentation(
    const PacketRef& packet
) const {
    return derive_selected_packet_byte_presentation(packet, std::nullopt);
}

std::optional<session_detail::SelectedPacketBytePresentation> CaptureSession::derive_selected_packet_byte_presentation(
    const PacketRef& packet,
    const std::optional<std::size_t> flow_index
) const {
    const auto packet_bytes = read_packet_data(packet);
    if (packet_bytes.empty()) {
        return std::nullopt;
    }
    const auto details = read_packet_details(packet, std::span<const std::uint8_t>(packet_bytes.data(), packet_bytes.size()));
    if (!details.has_value()) {
        return session_detail::build_captured_packet_fallback_presentation(packet);
    }

    std::optional<std::size_t> quic_flow_index {};
    if (flow_index.has_value()) {
        quic_flow_index = flow_index;
    } else if (!uses_v16_storage()) {
        const auto& connections = listed_connections();
        quic_flow_index = find_quic_flow_index_for_packet(connections, analysis_settings_, packet.packet_index);
    }
    auto quic_presentation = quic_flow_index.has_value()
        ? derive_quic_presentation_for_packet(*quic_flow_index, packet.packet_index)
        : std::optional<session_detail::QuicPresentationResult> {};

    return session_detail::build_selected_packet_byte_presentation(
        *details,
        packet,
        session_detail::SelectedPacketByteBuildOptions {
            .packet_bytes = std::span<const std::uint8_t>(packet_bytes.data(), packet_bytes.size()),
            .quic_presentation = std::move(quic_presentation),
        }
    );
}

session_detail::SelectedStreamItemDataPresentation CaptureSession::derive_selected_flow_stream_item_data(
    const std::size_t flow_index,
    const std::size_t max_packets_to_scan,
    const std::size_t limit,
    const std::uint64_t stream_item_index
) const {
    const auto make_unavailable =
        [&](const session_detail::StreamItemDataState state, std::string reason) {
            return session_detail::SelectedStreamItemDataPresentation {
                .stream_item_index = stream_item_index,
                .semantic_kind = session_detail::StreamItemDataSemanticKind::other,
                .source_kind = session_detail::StreamItemDataSourceKind::unavailable,
                .state = state,
                .assembly_kind = session_detail::StreamItemDataAssemblyKind::packet_local,
                .available_length = 0U,
                .declared_length = std::nullopt,
                .captured_packet_range = std::nullopt,
                .contributing_unit_count = std::nullopt,
                .contributing_unit_kind = std::nullopt,
                .quic_crypto_stream_offset = std::nullopt,
                .owned_bytes = {},
                .unavailable_reason = std::move(reason),
            };
        };

    if (stream_item_index == 0U) {
        return make_unavailable(
            session_detail::StreamItemDataState::unavailable,
            "Stream item index 0 is invalid."
        );
    }
    if (limit == 0U || max_packets_to_scan == 0U) {
        return make_unavailable(
            session_detail::StreamItemDataState::unavailable,
            "Selected stream item data requires non-zero packet and item bounds."
        );
    }
    if (!has_source_capture()) {
        return make_unavailable(
            session_detail::StreamItemDataState::unavailable,
            "Selected stream item data requires source capture bytes."
        );
    }

    const auto flow_metadata = selected_flow_metadata(flow_index);
    if (!flow_metadata.has_value()) {
        return make_unavailable(
            session_detail::StreamItemDataState::unavailable,
            "The selected flow index is outside the current flow metadata range."
        );
    }
    const auto flow_protocol = protocol_id(*flow_metadata);

    const auto current_rows = list_flow_stream_items_for_packet_prefix(flow_index, max_packets_to_scan, limit);

    if (!selected_flow_stream_context_.has_value() || !selected_flow_stream_context_->valid) {
        return make_unavailable(
            session_detail::StreamItemDataState::unavailable,
            "The bounded selected-flow stream context is unavailable."
        );
    }

    const auto& context = *selected_flow_stream_context_;
    if (context.flow_index != flow_index ||
        context.rows.size() != context.intra_packet_ordinals.size() ||
        context.rows.size() != context.stability_codes.size()) {
        return make_unavailable(
            session_detail::StreamItemDataState::unavailable,
            "The bounded selected-flow stream context is incompatible with this request."
        );
    }

    const auto current_row_it = std::find_if(current_rows.begin(), current_rows.end(), [&](const StreamItemRow& row) {
        return row.stream_item_index == stream_item_index;
    });
    if (current_row_it == current_rows.end()) {
        return make_unavailable(
            session_detail::StreamItemDataState::unavailable,
            "The selected stream item is stale or outside the requested bounded stream window."
        );
    }

    const auto context_row_it = std::find_if(context.rows.begin(), context.rows.end(), [&](const StreamItemRow& row) {
        return row.stream_item_index == stream_item_index;
    });
    if (context_row_it == context.rows.end()) {
        return make_unavailable(
            session_detail::StreamItemDataState::unavailable,
            "The bounded selected-flow stream context is incompatible with this request."
        );
    }

    const auto row_index = static_cast<std::size_t>(std::distance(context.rows.begin(), context_row_it));
    return session_detail::derive_selected_stream_item_data_presentation(
        *this,
        flow_index,
        flow_protocol,
        *current_row_it,
        decode_stream_stability(context.stability_codes[row_index]),
        context.intra_packet_ordinals[row_index],
        context.materialized_packet_window_count
    );
}

std::optional<std::vector<std::uint8_t>> CaptureSession::materialize_selected_flow_stream_item_data(
    const std::size_t flow_index,
    const std::size_t max_packets_to_scan,
    const std::size_t limit,
    const std::uint64_t stream_item_index
) const {
    const auto presentation = derive_selected_flow_stream_item_data(
        flow_index,
        max_packets_to_scan,
        limit,
        stream_item_index
    );
    return materialize_selected_flow_stream_item_data(flow_index, presentation);
}

std::optional<std::vector<std::uint8_t>> CaptureSession::materialize_selected_flow_stream_item_data(
    const session_detail::SelectedStreamItemDataPresentation& presentation
) const {
    if (presentation.source_kind == session_detail::StreamItemDataSourceKind::captured_packet_range) {
        if (!presentation.captured_packet_range.has_value()) {
            return std::nullopt;
        }
        const auto packet = find_packet(presentation.captured_packet_range->packet_index);
        if (!packet.has_value()) {
            return std::nullopt;
        }
        const auto packet_bytes = read_packet_data(*packet);
        if (packet_bytes.empty()) {
            return std::nullopt;
        }
        return session_detail::materialize_selected_stream_item_data(
            presentation,
            std::span<const std::uint8_t>(packet_bytes.data(), packet_bytes.size())
        );
    }

    return session_detail::materialize_selected_stream_item_data(presentation, {});
}

std::optional<std::vector<std::uint8_t>> CaptureSession::materialize_selected_flow_stream_item_data(
    const std::size_t flow_index,
    const session_detail::SelectedStreamItemDataPresentation& presentation
) const {
    if (presentation.source_kind == session_detail::StreamItemDataSourceKind::captured_packet_range) {
        if (!presentation.captured_packet_range.has_value()) {
            return std::nullopt;
        }
        const auto packet_context = selected_flow_packet_context_for_packet_index(
            flow_index,
            presentation.captured_packet_range->packet_index
        );
        if (!packet_context.has_value()) {
            return std::nullopt;
        }
        const auto packet_bytes = read_packet_data(packet_context->packet);
        if (packet_bytes.empty()) {
            return std::nullopt;
        }
        return session_detail::materialize_selected_stream_item_data(
            presentation,
            std::span<const std::uint8_t>(packet_bytes.data(), packet_bytes.size())
        );
    }

    return session_detail::materialize_selected_stream_item_data(presentation, {});
}

std::optional<std::string> CaptureSession::format_selected_flow_stream_item_data_hex_dump(
    const std::size_t flow_index,
    const std::size_t max_packets_to_scan,
    const std::size_t limit,
    const std::uint64_t stream_item_index
) const {
    const auto presentation = derive_selected_flow_stream_item_data(
        flow_index,
        max_packets_to_scan,
        limit,
        stream_item_index
    );
    return format_selected_flow_stream_item_data_hex_dump(flow_index, presentation);
}

std::optional<std::string> CaptureSession::format_selected_flow_stream_item_data_hex_dump(
    const session_detail::SelectedStreamItemDataPresentation& presentation
) const {
    HexDumpService service {};

    if (presentation.source_kind == session_detail::StreamItemDataSourceKind::captured_packet_range) {
        if (!presentation.captured_packet_range.has_value()) {
            return std::nullopt;
        }
        const auto packet = find_packet(presentation.captured_packet_range->packet_index);
        if (!packet.has_value()) {
            return std::nullopt;
        }
        const auto packet_bytes = read_packet_data(*packet);
        if (packet_bytes.empty()) {
            return std::nullopt;
        }
        return session_detail::format_selected_stream_item_data_hex_dump(
            presentation,
            std::span<const std::uint8_t>(packet_bytes.data(), packet_bytes.size()),
            service
        );
    }

    return session_detail::format_selected_stream_item_data_hex_dump(presentation, {}, service);
}

std::optional<std::string> CaptureSession::format_selected_flow_stream_item_data_hex_dump(
    const std::size_t flow_index,
    const session_detail::SelectedStreamItemDataPresentation& presentation
) const {
    HexDumpService service {};

    if (presentation.source_kind == session_detail::StreamItemDataSourceKind::captured_packet_range) {
        if (!presentation.captured_packet_range.has_value()) {
            return std::nullopt;
        }
        const auto packet_context = selected_flow_packet_context_for_packet_index(
            flow_index,
            presentation.captured_packet_range->packet_index
        );
        if (!packet_context.has_value()) {
            return std::nullopt;
        }
        const auto packet_bytes = read_packet_data(packet_context->packet);
        if (packet_bytes.empty()) {
            return std::nullopt;
        }
        return session_detail::format_selected_stream_item_data_hex_dump(
            presentation,
            std::span<const std::uint8_t>(packet_bytes.data(), packet_bytes.size()),
            service
        );
    }

    return session_detail::format_selected_stream_item_data_hex_dump(presentation, {}, service);
}

bool CaptureSession::export_selected_flow_stream_item_data(
    const std::size_t flow_index,
    const std::size_t max_packets_to_scan,
    const std::size_t limit,
    const std::uint64_t stream_item_index,
    const session_detail::ByteExportFormat format,
    const std::filesystem::path& output_path,
    std::string* out_error_text
) const {
    const auto presentation = derive_selected_flow_stream_item_data(
        flow_index,
        max_packets_to_scan,
        limit,
        stream_item_index
    );
    const auto materialized = materialize_selected_flow_stream_item_data(flow_index, presentation);
    if (!materialized.has_value()) {
        if (out_error_text != nullptr) {
            *out_error_text = "The selected stream item data is unavailable for export.";
        }
        return false;
    }

    HexDumpService service {};
    return session_detail::write_byte_export_file(output_path, *materialized, format, service, out_error_text);
}

std::optional<std::string> CaptureSession::format_selected_packet_byte_view_hex_dump(
    const PacketRef& packet,
    const session_detail::SelectedPacketByteViewId& id
) const {
    const auto presentation = derive_selected_packet_byte_presentation(packet);
    if (!presentation.has_value()) {
        return std::nullopt;
    }

    const auto bytes = read_packet_data(packet);
    if (bytes.empty()) {
        return std::nullopt;
    }

    HexDumpService service {};
    return session_detail::format_selected_packet_byte_view_hex_dump(
        *presentation,
        id,
        std::span<const std::uint8_t>(bytes.data(), bytes.size()),
        service
    );
}

bool CaptureSession::export_selected_packet_byte_view(
    const PacketRef& packet,
    const session_detail::SelectedPacketByteViewId& id,
    const session_detail::ByteExportFormat format,
    const std::filesystem::path& output_path,
    std::string* out_error_text
) const {
    return export_selected_packet_byte_view(
        packet,
        id,
        format,
        output_path,
        std::nullopt,
        out_error_text
    );
}

bool CaptureSession::export_selected_packet_byte_view(
    const PacketRef& packet,
    const session_detail::SelectedPacketByteViewId& id,
    const session_detail::ByteExportFormat format,
    const std::filesystem::path& output_path,
    const std::optional<std::size_t> flow_index,
    std::string* out_error_text
) const {
    const auto presentation = derive_selected_packet_byte_presentation(packet, flow_index);
    if (!presentation.has_value()) {
        if (out_error_text != nullptr) {
            *out_error_text = "The selected packet byte view is unavailable for export.";
        }
        return false;
    }

    const auto bytes = read_packet_data(packet);
    if (bytes.empty()) {
        if (out_error_text != nullptr) {
            *out_error_text = "The selected packet bytes are unavailable for export.";
        }
        return false;
    }

    const auto materialized = session_detail::materialize_selected_packet_byte_view(
        *presentation,
        id,
        std::span<const std::uint8_t>(bytes.data(), bytes.size())
    );
    if (!materialized.has_value()) {
        if (out_error_text != nullptr) {
            *out_error_text = "The selected packet byte view is unavailable for export.";
        }
        return false;
    }

    HexDumpService service {};
    return session_detail::write_byte_export_file(output_path, materialized->bytes, format, service, out_error_text);
}

std::string CaptureSession::read_packet_hex_dump(const PacketRef& packet) const {
    const auto bytes = read_packet_data(packet);
    if (bytes.empty()) {
        return {};
    }

    HexDumpService service {};
    return service.format(bytes);
}

std::string CaptureSession::read_packet_payload_hex_dump(const PacketRef& packet) const {
    const auto bytes = read_packet_data(packet);
    if (bytes.empty()) {
        return {};
    }

    PacketPayloadService payload_service {};
    const auto payload_bytes = payload_service.extract_packet_details_payload(bytes, packet.data_link_type);

    HexDumpService hex_dump_service {};
    return hex_dump_service.format(payload_bytes);
}

std::optional<std::string> analyze_direct_packet_application_protocol_details(
    std::span<const std::uint8_t> packet_bytes,
    const std::uint32_t data_link_type
) {
    TlsPacketProtocolAnalyzer tls_analyzer {};
    if (const auto tls_details = tls_analyzer.analyze(packet_bytes, data_link_type); tls_details.has_value()) {
        return tls_details;
    }

    QuicPacketProtocolAnalyzer quic_analyzer {};
    if (const auto quic_details = quic_analyzer.analyze(packet_bytes, data_link_type); quic_details.has_value()) {
        return quic_details;
    }

    DnsPacketProtocolAnalyzer dns_analyzer {};
    if (const auto dns_details = dns_analyzer.analyze(packet_bytes, data_link_type); dns_details.has_value()) {
        return dns_details;
    }

    HttpPacketProtocolAnalyzer http_analyzer {};
    return http_analyzer.analyze(packet_bytes, data_link_type);
}

std::optional<std::pair<std::uint16_t, std::uint16_t>> read_effective_udp_ports(
    std::span<const std::uint8_t> packet_bytes,
    const EffectiveTransportPayloadDetails& effective_payload
) {
    if (effective_payload.transport != EffectiveTransportKind::udp) {
        return std::nullopt;
    }

    const auto transport_header_offset = static_cast<std::size_t>(effective_payload.transport_header_offset);
    if (transport_header_offset + detail::kUdpHeaderSize > packet_bytes.size()) {
        return std::nullopt;
    }

    return std::pair<std::uint16_t, std::uint16_t> {
        detail::read_be16(packet_bytes, transport_header_offset),
        detail::read_be16(packet_bytes, transport_header_offset + 2U),
    };
}

std::optional<std::string> analyze_effective_packet_application_protocol_details(
    std::span<const std::uint8_t> packet_bytes,
    const PacketDetails& details
) {
    if (!details.effective_transport_payload.has_value()) {
        return std::nullopt;
    }

    PacketPayloadService payload_service {};
    const auto payload = payload_service.extract_effective_transport_payload_view(
        packet_bytes,
        *details.effective_transport_payload
    );
    if (!payload.found || payload.payload.empty()) {
        return std::nullopt;
    }

    TlsPacketProtocolAnalyzer tls_analyzer {};
    if (const auto tls_details = tls_analyzer.analyze_payload(payload.payload); tls_details.has_value()) {
        return tls_details;
    }

    if (details.effective_transport_payload->transport == EffectiveTransportKind::udp) {
        if (const auto udp_ports = read_effective_udp_ports(packet_bytes, *details.effective_transport_payload);
            udp_ports.has_value()) {
            QuicPacketProtocolAnalyzer quic_analyzer {};
            if (const auto quic_details =
                    quic_analyzer.analyze_udp_payload(payload.payload, udp_ports->first, udp_ports->second);
                quic_details.has_value()) {
                return quic_details;
            }
        }
    }

    DnsPacketProtocolAnalyzer dns_analyzer {};
    if (const auto dns_details = dns_analyzer.analyze_payload(payload.payload, payload.offset); dns_details.has_value()) {
        return dns_details;
    }

    HttpPacketProtocolAnalyzer http_analyzer {};
    return http_analyzer.analyze_payload(payload.payload);
}

std::string CaptureSession::read_packet_protocol_details_text(const PacketRef& packet) const {
    const auto bytes = read_packet_data(packet);
    if (bytes.empty()) {
        return std::string {kUnavailableProtocolDetailsMessage};
    }
    const auto packet_bytes = std::span<const std::uint8_t>(bytes.data(), bytes.size());

    PacketDetailsService details_service {};
    const auto details = details_service.decode_best_effort(bytes, packet);
    if (details.has_value() &&
        session_detail::derive_ip_fragmentation_state_from_packet_details(
            packet_bytes,
            packet,
            *details
        ).value_or(false)) {
        return std::string {kFragmentedProtocolDetailsMessage};
    }

    if (packet.captured_length < packet.original_length) {
        if (details.has_value()) {
            if (const auto generic_details = build_basic_protocol_details_text(*details); generic_details.has_value()) {
                return *generic_details;
            }
        }
        return std::string {kNoProtocolDetailsMessage};
    }

    if (details.has_value() && details->effective_transport_payload.has_value()) {
        if (const auto protocol_details = analyze_effective_packet_application_protocol_details(packet_bytes, *details);
            protocol_details.has_value()) {
            return *protocol_details;
        }
    } else if (const auto protocol_details = analyze_direct_packet_application_protocol_details(packet_bytes, packet.data_link_type);
               protocol_details.has_value()) {
        return *protocol_details;
    }

    if (const auto details = details_service.decode(bytes, packet); details.has_value()) {
        if (const auto generic_details = build_basic_protocol_details_text(*details); generic_details.has_value()) {
            return *generic_details;
        }
    }

    if (const auto details = details_service.decode_best_effort(bytes, packet); details.has_value()) {
        if (const auto generic_details = build_basic_protocol_details_text(*details); generic_details.has_value()) {
            return *generic_details;
        }
    }

    return std::string {kNoProtocolDetailsMessage};
}
std::optional<ReassemblyResult> CaptureSession::reassemble_flow_direction(const ReassemblyRequest& request) const {
    if (!has_loaded_state_) {
        return std::nullopt;
    }

    if (!has_source_capture()) {
        return std::nullopt;
    }

    const auto flow_metadata = selected_flow_metadata(request.flow_index);
    if (!flow_metadata.has_value() || protocol_id(*flow_metadata) != ProtocolId::tcp) {
        return std::nullopt;
    }

    auto packet_source = make_selected_flow_packet_access_source_for_flow(request.flow_index);
    if (!packet_source) {
        return std::nullopt;
    }
    const auto direction_packets = read_all_direction_packets(*packet_source, request.direction);
    if (!direction_packets.has_value()) {
        return std::nullopt;
    }

    ReassemblyService service {};
    return service.reassemble_tcp_payload(
        *this,
        request,
        std::span<const PacketRef>(direction_packets->data(), direction_packets->size())
    );
}
std::optional<ReassemblyResult> CaptureSession::reassemble_flow_direction(
    const ReassemblyRequest& request,
    const std::span<const PacketRef> direction_packets
) const {
    if (!has_loaded_state_ || !has_source_capture()) {
        return std::nullopt;
    }

    const auto flow_metadata = selected_flow_metadata(request.flow_index);
    if (!flow_metadata.has_value() || protocol_id(*flow_metadata) != ProtocolId::tcp) {
        return std::nullopt;
    }

    ReassemblyService service {};
    return service.reassemble_tcp_payload(*this, request, direction_packets);
}

std::optional<ReassemblyResult> CaptureSession::reassemble_selected_flow_stream_direction_prefix(
    const std::size_t flow_index,
    const std::size_t max_packets_to_scan,
    const Direction direction,
    const std::size_t max_bytes
) const {
    const auto prefix_resolution = prepare_selected_flow_tcp_prefix_context(flow_index, max_packets_to_scan);
    if (prefix_resolution.context == nullptr) {
        return std::nullopt;
    }

    const auto& context = *prefix_resolution.context;
    const auto direction_packets = direction == Direction::a_to_b
        ? std::span<const PacketRef>(context.prefix_packets_a.data(), context.prefix_packets_a.size())
        : std::span<const PacketRef>(context.prefix_packets_b.data(), context.prefix_packets_b.size());
    if (direction_packets.empty()) {
        return std::nullopt;
    }

    return reassemble_flow_direction(
        ReassemblyRequest {
            .flow_index = flow_index,
            .direction = direction,
            .max_packets = direction_packets.size(),
            .max_bytes = max_bytes,
        },
        direction_packets
    );
}

std::optional<std::string> CaptureSession::derive_quic_service_hint_for_flow(const std::size_t flow_index) const {
    if (!has_source_capture()) {
        return std::nullopt;
    }

    const auto flow_metadata = selected_flow_metadata(flow_index);
    if (!flow_metadata.has_value() || flow_metadata->protocol != ProtocolId::udp) {
        return std::nullopt;
    }

    constexpr std::size_t kOnDemandQuicHintPacketBudget = 4U;
    FlowHintService hint_service {analysis_settings_, true};
    const auto packet_source = make_selected_flow_packet_access_source_for_flow(flow_index);
    if (!packet_source) {
        return std::nullopt;
    }

    const auto try_direction = [&](const FlowDirectionalKey& flow_key, const Direction direction) -> std::optional<std::string> {
        const auto direction_packets = packet_source->read_direction(direction, 0U, kOnDemandQuicHintPacketBudget);
        if (!direction_packets) {
            return std::nullopt;
        }

        for (const auto& packet : direction_packets.packet_refs) {
            const auto packet_bytes = read_packet_data(packet);
            if (packet_bytes.empty()) {
                continue;
            }
            PacketDetailsService details_service {};
            if (const auto details = details_service.decode_best_effort(packet_bytes, packet);
                details.has_value() &&
                session_detail::derive_ip_fragmentation_state_from_packet_details(
                    std::span<const std::uint8_t>(packet_bytes.data(), packet_bytes.size()),
                    packet,
                    *details
                ).value_or(false)) {
                continue;
            }

            const auto hint = std::visit(
                [&](const auto& typed_flow_key) {
                    return hint_service.detect(
                        std::span<const std::uint8_t>(packet_bytes.data(), packet_bytes.size()),
                        packet.data_link_type,
                        typed_flow_key
                    );
                },
                flow_key
            );
            if (!hint.service_hint.empty()) {
                return hint.service_hint;
            }
        }

        return std::nullopt;
    };

    const auto try_flow =
        [&](const std::optional<FlowDirectionalKey>& flow_key, const Direction direction) -> std::optional<std::string> {
        if (!flow_key.has_value() ||
            directional_key_src_port(*flow_key) == 443U ||
            directional_key_dst_port(*flow_key) != 443U) {
            return std::nullopt;
        }
        return try_direction(*flow_key, direction);
    };

    if (const auto from_flow_a = try_flow(directional_flow_key(*flow_metadata, Direction::a_to_b), Direction::a_to_b);
        from_flow_a.has_value()) {
        return from_flow_a;
    }

    return try_flow(directional_flow_key(*flow_metadata, Direction::b_to_a), Direction::b_to_a);
}

std::optional<std::string> CaptureSession::derive_quic_protocol_text_for_packet(
    const std::size_t flow_index,
    const std::uint64_t packet_index
) const {
    return derive_quic_protocol_text_for_packet_context(flow_index, std::vector<std::uint64_t> {packet_index});
}

std::optional<session_detail::QuicPresentationResult> CaptureSession::derive_quic_presentation_for_packet(
    const std::size_t flow_index,
    const std::uint64_t packet_index
) const {
    return derive_quic_presentation_for_packet_context(flow_index, std::vector<std::uint64_t> {packet_index});
}

std::optional<session_detail::QuicPresentationResult> CaptureSession::derive_quic_presentation_for_packet_context(
    const std::size_t flow_index,
    const std::vector<std::uint64_t>& packet_indices
) const {
    if (!has_source_capture() || packet_indices.empty()) {
        return std::nullopt;
    }

    const auto flow_metadata = selected_flow_metadata(flow_index);
    if (!flow_metadata.has_value() ||
        effective_protocol_hint(*flow_metadata, analysis_settings_) != FlowProtocolHint::quic) {
        return std::nullopt;
    }

    std::vector<std::uint64_t> selected_packet_indices = packet_indices;
    std::sort(selected_packet_indices.begin(), selected_packet_indices.end());
    selected_packet_indices.erase(
        std::unique(selected_packet_indices.begin(), selected_packet_indices.end()),
        selected_packet_indices.end()
    );
    const auto packet_source = make_selected_flow_packet_access_source_for_flow(flow_index);
    if (!packet_source) {
        return std::nullopt;
    }

    std::optional<Direction> selected_direction {};
    for (const auto packet_index : selected_packet_indices) {
        const auto packet_context = session_detail::selected_flow_packet_context_for_packet_index(
            *packet_source,
            packet_index
        );
        if (!packet_context.packet.has_value()) {
            return std::nullopt;
        }

        if (!selected_direction.has_value()) {
            selected_direction = packet_context.packet->direction;
            continue;
        }

        if (*selected_direction != packet_context.packet->direction) {
            return std::nullopt;
        }
    }
    if (!selected_direction.has_value()) {
        return std::nullopt;
    }

    if (flow_metadata->protocol != ProtocolId::udp) {
        return std::nullopt;
    }

    const auto selected_flow_key = directional_flow_key(*flow_metadata, *selected_direction);
    if (!selected_flow_key.has_value()) {
        return std::nullopt;
    }

    const auto initial_secret_connection_id = cached_or_bounded_quic_client_initial_connection_id_for_packet_source(
        flow_index,
        *packet_source,
        likely_quic_client_initial_direction(*flow_metadata)
    );
    const auto initial_secret_connection_id_span = initial_secret_connection_id.has_value()
        ? std::span<const std::uint8_t>(initial_secret_connection_id->data(), initial_secret_connection_id->size())
        : std::span<const std::uint8_t> {};

    return std::visit(
        [&](const auto& flow_key) -> std::optional<session_detail::QuicPresentationResult> {
            return build_quic_presentation_for_selected_direction(
                *this,
                flow_key,
                *packet_source,
                *selected_direction,
                selected_packet_indices,
                initial_secret_connection_id_span,
                flow_index
            );
        },
        *selected_flow_key
    );
}

std::optional<std::vector<std::uint8_t>>
CaptureSession::cached_or_bounded_quic_client_initial_connection_id_for_packet_source(
    const std::size_t flow_index,
    const session_detail::SelectedFlowPacketAccessSource& source,
    const std::optional<Direction> preferred_client_direction
) const {
    if (const auto cached = quic_initial_connection_id_cache_.lookup(flow_index); cached.has_value()) {
        return cached->status == QuicInitialConnectionIdDiscoveryStatus::found
            ? std::optional<std::vector<std::uint8_t>> {cached->connection_id}
            : std::nullopt;
    }

    const auto result = find_quic_client_initial_connection_id_for_bounded_runtime_packet_source_result(
        *this,
        source,
        preferred_client_direction,
        flow_index
    );
    quic_initial_connection_id_cache_.store_authoritative_result(flow_index, result);
    return result.status == QuicInitialConnectionIdDiscoveryStatus::found
        ? std::optional<std::vector<std::uint8_t>> {result.connection_id}
        : std::nullopt;
}

std::optional<std::string> CaptureSession::derive_quic_protocol_text_for_packet_context(
    const std::size_t flow_index,
    const std::vector<std::uint64_t>& packet_indices
) const {
    const auto result = derive_quic_presentation_for_packet_context(flow_index, packet_indices);
    return result.has_value() ? format_quic_presentation_protocol_text(*result) : std::nullopt;
}

std::optional<std::string> CaptureSession::derive_quic_protocol_details_for_packet(
    const std::size_t flow_index,
    const std::uint64_t packet_index
) const {
    return derive_quic_protocol_details_for_packet_context(flow_index, std::vector<std::uint64_t> {packet_index});
}

std::optional<std::string> CaptureSession::derive_quic_protocol_details_for_packet_context(
    const std::size_t flow_index,
    const std::vector<std::uint64_t>& packet_indices
) const {
    const auto result = derive_quic_presentation_for_packet_context(flow_index, packet_indices);
    return result.has_value() ? format_quic_presentation_enrichment(*result) : std::nullopt;
}

std::vector<FlowRow> CaptureSession::list_flows() const {
    if (uses_v16_storage()) {
        std::vector<FlowRow> rows {};
        rows.reserve(v16_storage_->flows.size());
        for (const auto& flow : v16_storage_->flows) {
            const auto row = make_flow_row(flow, analysis_settings_);
            if (row.has_value()) {
                rows.push_back(*row);
            }
        }
        return rows;
    }

    const auto& connections = listed_connections();
    std::vector<FlowRow> rows {};
    rows.reserve(connections.size());

    for (std::size_t index = 0; index < connections.size(); ++index) {
        const auto row = make_flow_row(index, connections[index], analysis_settings_);
        if (row.has_value()) {
            rows.push_back(*row);
        }
    }

    return rows;
}

std::optional<FlowRow> CaptureSession::flow_row(const std::size_t flow_index) const {
    if (uses_v16_storage()) {
        if (flow_index >= v16_storage_->flows.size()) {
            return std::nullopt;
        }
        return make_flow_row(v16_storage_->flows[flow_index], analysis_settings_);
    }

    const auto& connections = listed_connections();
    if (flow_index >= connections.size()) {
        return std::nullopt;
    }

    return make_flow_row(flow_index, connections[flow_index], analysis_settings_);
}

std::optional<FlowAnalysisResult> CaptureSession::get_flow_analysis(const std::size_t flow_index) const {
    if (uses_v16_storage()) {
        if (flow_index >= v16_storage_->flows.size()) {
            return std::nullopt;
        }
        auto packet_source = make_selected_flow_packet_access_source_for_flow(flow_index);
        if (!packet_source) {
            return std::nullopt;
        }
        const auto packets_a = read_all_direction_packets(*packet_source, Direction::a_to_b);
        const auto packets_b = read_all_direction_packets(*packet_source, Direction::b_to_a);
        if (!packets_a.has_value() || !packets_b.has_value()) {
            return std::nullopt;
        }

        const auto& flow = v16_storage_->flows[flow_index];
        FlowAnalysisService service {};
        auto result = service.analyze(FlowAnalysisInput {
            .protocol = flow.protocol,
            .protocol_hint = flow.protocol_hint,
            .service_hint = flow.service_hint,
            .quic_version = flow.quic_version,
            .tls_version = flow.tls_version,
            .aggregate_stats = flow.aggregate_stats,
            .total_packets = flow.packet_count,
            .total_bytes = flow.total_bytes,
            .packets_a_to_b = flow.packets_a_to_b,
            .packets_b_to_a = flow.packets_b_to_a,
            .bytes_a_to_b = flow.original_bytes_a_to_b,
            .bytes_b_to_a = flow.original_bytes_b_to_a,
            .packets_for_a_to_b = std::span<const PacketRef>(packets_a->data(), packets_a->size()),
            .packets_for_b_to_a = std::span<const PacketRef>(packets_b->data(), packets_b->size()),
        });
        enrich_flow_analysis_sequence_preview(flow_index, result);
        const auto hint = effective_protocol_hint(flow, analysis_settings_);
        result.protocol_hint = hint == FlowProtocolHint::unknown
            ? std::string {}
            : std::string(flow_protocol_hint_text(hint));
        return result;
    }

    const auto& connections = listed_connections();
    if (flow_index >= connections.size()) {
        return std::nullopt;
    }

    const auto packet_source = make_selected_flow_packet_access_source(connections[flow_index]);
    const auto packets_a = read_all_direction_packets(packet_source, Direction::a_to_b);
    const auto packets_b = read_all_direction_packets(packet_source, Direction::b_to_a);
    if (!packets_a.has_value() || !packets_b.has_value()) {
        return std::nullopt;
    }

    FlowAnalysisService service {};
    const auto build_input = [&](const auto& connection) {
        return FlowAnalysisInput {
            .protocol = connection.key.protocol,
            .protocol_hint = connection.protocol_hint,
            .service_hint = connection.service_hint,
            .quic_version = connection.quic_version,
            .tls_version = connection.tls_version,
            .aggregate_stats = connection.aggregate_stats,
            .total_packets = connection.packet_count,
            .total_bytes = connection.total_bytes,
            .packets_a_to_b = connection.flow_a.packet_count,
            .packets_b_to_a = connection.flow_b.packet_count,
            .bytes_a_to_b = connection.flow_a.total_bytes,
            .bytes_b_to_a = connection.flow_b.total_bytes,
            .packets_for_a_to_b = std::span<const PacketRef>(packets_a->data(), packets_a->size()),
            .packets_for_b_to_a = std::span<const PacketRef>(packets_b->data(), packets_b->size()),
        };
    };
    auto result = connections[flow_index].family == FlowAddressFamily::ipv4
        ? service.analyze(build_input(*connections[flow_index].ipv4))
        : service.analyze(build_input(*connections[flow_index].ipv6));
    enrich_flow_analysis_sequence_preview(flow_index, result);
    const auto hint = effective_protocol_hint(connections[flow_index], analysis_settings_);
    result.protocol_hint = hint == FlowProtocolHint::unknown ? std::string {} : std::string(flow_protocol_hint_text(hint));
    return result;
}

std::vector<PacketRow> CaptureSession::list_flow_packets(const std::size_t flow_index) const {
    return list_flow_packets(flow_index, 0U, flow_packet_count(flow_index));
}

std::vector<PacketRow> CaptureSession::list_flow_packets(
    const std::size_t flow_index,
    const std::size_t offset,
    const std::size_t limit
) const {
    auto source = make_selected_flow_packet_access_source_for_flow(flow_index);
    if (!source) {
        return {};
    }

    return slice_connection_packets(
        *source,
        offset,
        limit
    );
}

std::vector<UnrecognizedPacketRow> CaptureSession::list_unrecognized_packets() const {
    auto source = make_unrecognized_packet_access_source_for_capture();
    if (!source) {
        return {};
    }
    const auto count_result = source->row_count();
    if (!count_result) {
        return {};
    }

    return list_unrecognized_packets_from_source(*source, 0U, count_result.row_count);
}

std::vector<UnrecognizedPacketRow> CaptureSession::list_unrecognized_packets(
    const std::size_t offset,
    const std::size_t limit
) const {
    auto source = make_unrecognized_packet_access_source_for_capture();
    if (!source) {
        return {};
    }
    return list_unrecognized_packets_from_source(
        *source,
        static_cast<std::uint64_t>(offset),
        static_cast<std::uint64_t>(limit)
    );
}

std::vector<std::uint64_t> CaptureSession::suspected_tcp_retransmission_packet_indices(const std::size_t flow_index) const {
    return suspected_tcp_retransmission_packet_indices(flow_index, flow_packet_count(flow_index));
}

std::vector<std::uint64_t> CaptureSession::suspected_tcp_retransmission_packet_indices(
    const std::size_t flow_index,
    const std::size_t max_packets_to_scan
) const {
    if (!has_source_capture()) {
        return {};
    }

    const auto prefix_resolution = prepare_selected_flow_tcp_prefix_context(flow_index, max_packets_to_scan);
    if (prefix_resolution.context == nullptr) {
        return {};
    }

    const auto& context = *prefix_resolution.context;

    prepare_selected_flow_packet_cache(flow_index, context);
    return context.family == FlowAddressFamily::ipv4
        ? collect_suspected_tcp_retransmission_packet_indices(
            *this,
            flow_index,
            context.prefix_packets_a,
            context.prefix_packets_b,
            max_packets_to_scan
        )
        : collect_suspected_tcp_retransmission_packet_indices(
            *this,
            flow_index,
            context.prefix_packets_a,
            context.prefix_packets_b,
            max_packets_to_scan
        );
}

void CaptureSession::set_selected_flow_tcp_payload_suppression(
    const std::size_t flow_index,
    const std::vector<std::uint64_t>& packet_indices
) noexcept {
    set_selected_flow_tcp_payload_suppression(flow_index, packet_indices, flow_packet_count(flow_index));
}

void CaptureSession::set_selected_flow_tcp_payload_suppression(
    const std::size_t flow_index,
    const std::vector<std::uint64_t>& packet_indices,
    const std::size_t max_packets_to_scan
) noexcept {
    prepare_selected_flow_tcp_payload_suppression(flow_index, packet_indices, max_packets_to_scan);
}

void CaptureSession::prepare_selected_flow_tcp_payload_suppression(
    const std::size_t flow_index,
    const std::vector<std::uint64_t>& packet_indices,
    const std::size_t max_packets_to_scan
) const noexcept {
    const auto prefix_resolution = prepare_selected_flow_tcp_prefix_context(flow_index, max_packets_to_scan);
    if (prefix_resolution.context == nullptr) {
        selected_flow_tcp_payload_suppression_.reset();
        return;
    }

    const auto& context = *prefix_resolution.context;

    const std::set<std::uint64_t> exact_duplicate_packet_indices(packet_indices.begin(), packet_indices.end());

    const auto analysis = context.family == FlowAddressFamily::ipv4
        ? analyze_selected_flow_tcp_payload_suppression(
            *this,
            flow_index,
            context.prefix_packets_a,
            context.prefix_packets_b,
            exact_duplicate_packet_indices,
            context.prefix_count_a,
            context.prefix_count_b
        )
        : analyze_selected_flow_tcp_payload_suppression(
            *this,
            flow_index,
            context.prefix_packets_a,
            context.prefix_packets_b,
            exact_duplicate_packet_indices,
            context.prefix_count_a,
            context.prefix_count_b
        );

    if (analysis.packet_contributions.empty() &&
        !analysis.gap_state_a_to_b.tainted_by_gap &&
        !analysis.gap_state_b_to_a.tainted_by_gap) {
        selected_flow_tcp_payload_suppression_.reset();
        return;
    }

    SelectedFlowTcpPayloadSuppression suppression {};
    suppression.flow_index = flow_index;
    suppression.gap_state_a_to_b = SelectedFlowTcpDirectionalGapState {
        .tainted_by_gap = analysis.gap_state_a_to_b.tainted_by_gap,
        .first_gap_packet_index = analysis.gap_state_a_to_b.first_gap_packet_index,
    };
    suppression.gap_state_b_to_a = SelectedFlowTcpDirectionalGapState {
        .tainted_by_gap = analysis.gap_state_b_to_a.tainted_by_gap,
        .first_gap_packet_index = analysis.gap_state_b_to_a.first_gap_packet_index,
    };
    for (const auto& [packet_index, contribution] : analysis.packet_contributions) {
        suppression.packet_contributions.insert_or_assign(packet_index, SelectedFlowTcpPayloadContribution {
            .suppress_entire_packet = contribution.suppress_entire_packet,
            .trim_prefix_bytes = contribution.trim_prefix_bytes,
        });
    }
    selected_flow_tcp_payload_suppression_ = std::move(suppression);
}

void CaptureSession::clear_selected_flow_tcp_payload_suppression() noexcept {
    selected_flow_tcp_payload_suppression_.reset();
}

bool CaptureSession::should_suppress_selected_flow_tcp_payload(
    const std::size_t flow_index,
    const std::uint64_t packet_index
) const noexcept {
    if (!selected_flow_tcp_payload_suppression_.has_value() || selected_flow_tcp_payload_suppression_->flow_index != flow_index) {
        return false;
    }

    const auto it = selected_flow_tcp_payload_suppression_->packet_contributions.find(packet_index);
    return it != selected_flow_tcp_payload_suppression_->packet_contributions.end() && it->second.suppress_entire_packet;
}

std::size_t CaptureSession::selected_flow_tcp_payload_trim_prefix_bytes(
    const std::size_t flow_index,
    const std::uint64_t packet_index
) const noexcept {
    if (!selected_flow_tcp_payload_suppression_.has_value() || selected_flow_tcp_payload_suppression_->flow_index != flow_index) {
        return 0U;
    }

    const auto it = selected_flow_tcp_payload_suppression_->packet_contributions.find(packet_index);
    return it == selected_flow_tcp_payload_suppression_->packet_contributions.end()
        ? 0U
        : it->second.trim_prefix_bytes;
}

bool CaptureSession::selected_flow_tcp_direction_tainted_by_gap(
    const std::size_t flow_index,
    const Direction direction
) const noexcept {
    if (!selected_flow_tcp_payload_suppression_.has_value() || selected_flow_tcp_payload_suppression_->flow_index != flow_index) {
        return false;
    }

    const auto& gap_state = direction == Direction::a_to_b
        ? selected_flow_tcp_payload_suppression_->gap_state_a_to_b
        : selected_flow_tcp_payload_suppression_->gap_state_b_to_a;
    return gap_state.tainted_by_gap;
}

std::optional<std::uint64_t> CaptureSession::selected_flow_tcp_direction_first_gap_packet_index(
    const std::size_t flow_index,
    const Direction direction
) const noexcept {
    if (!selected_flow_tcp_payload_suppression_.has_value() || selected_flow_tcp_payload_suppression_->flow_index != flow_index) {
        return std::nullopt;
    }

    const auto& gap_state = direction == Direction::a_to_b
        ? selected_flow_tcp_payload_suppression_->gap_state_a_to_b
        : selected_flow_tcp_payload_suppression_->gap_state_b_to_a;
    if (!gap_state.tainted_by_gap || gap_state.first_gap_packet_index == 0U) {
        return std::nullopt;
    }

    return gap_state.first_gap_packet_index;
}

std::size_t CaptureSession::flow_packet_count(const std::size_t flow_index) const noexcept {
    auto source = make_selected_flow_packet_access_source_for_flow(flow_index);
    if (!source) {
        return 0U;
    }

    return selected_flow_packet_count(*source);
}

std::size_t CaptureSession::unrecognized_packet_count() const noexcept {
    if (uses_v16_storage()) {
        return static_cast<std::size_t>(std::min<std::uint64_t>(
            state_.packet_statistics.unrecognized_packet_count,
            static_cast<std::uint64_t>(std::numeric_limits<std::size_t>::max())
        ));
    }
    return state_.unrecognized_packets.size();
}

UnrecognizedPacketStatistics CaptureSession::unrecognized_packet_statistics() const noexcept {
    return UnrecognizedPacketStatistics {
        .packet_count = state_.packet_statistics.unrecognized_packet_count,
        .captured_bytes = state_.packet_statistics.unrecognized_captured_bytes,
        .original_bytes = state_.packet_statistics.unrecognized_original_bytes,
    };
}

std::vector<StreamItemRow> CaptureSession::list_flow_stream_items(const std::size_t flow_index) const {
    return list_flow_stream_items(flow_index, 0U, std::numeric_limits<std::size_t>::max());
}

std::vector<StreamItemRow> CaptureSession::list_flow_stream_items(
    const std::size_t flow_index,
    const std::size_t offset,
    const std::size_t limit
) const {
    if (limit == 0U || !has_source_capture()) {
        return {};
    }

    const auto flow_metadata = selected_flow_metadata(flow_index);
    auto packet_source = make_selected_flow_packet_access_source_for_flow(flow_index);
    if (!flow_metadata.has_value() || !packet_source) {
        return {};
    }

    const auto flow_protocol = protocol_id(*flow_metadata);
    if (flow_protocol != ProtocolId::tcp && flow_protocol != ProtocolId::udp && flow_protocol != ProtocolId::arp) {
        return {};
    }

    const auto maxTarget = std::numeric_limits<std::size_t>::max();
    const auto target = (offset > maxTarget - limit) ? maxTarget : offset + limit;
    const auto max_packets_to_scan = flow_packet_count(flow_index);
    const auto built_rows = build_flow_stream_items_bounded(
        *this,
        *flow_metadata,
        *packet_source,
        flow_index,
        max_packets_to_scan,
        target,
        analysis_settings_
    );
    auto rows = project_built_stream_rows(built_rows, built_rows.size());

    if (offset >= rows.size()) {
        return {};
    }

    const auto slice_end = std::min(rows.size(), target);
    return std::vector<StreamItemRow>(rows.begin() + static_cast<std::ptrdiff_t>(offset), rows.begin() + static_cast<std::ptrdiff_t>(slice_end));
}

std::vector<StreamItemRow> CaptureSession::list_flow_stream_items_for_packet_prefix(
    const std::size_t flow_index,
    const std::size_t max_packets_to_scan,
    const std::size_t limit
) const {
    if (limit == 0U || max_packets_to_scan == 0U || !has_source_capture()) {
        return {};
    }

    const auto total_packets = flow_packet_count(flow_index);
    const auto bounded_packet_budget = std::min(total_packets, max_packets_to_scan);
    const auto prefix_resolution = prepare_selected_flow_tcp_prefix_context(flow_index, bounded_packet_budget);
    if (prefix_resolution.context != nullptr) {
        prepare_selected_flow_packet_cache(flow_index, *prefix_resolution.context);
    } else {
        prepare_selected_flow_packet_cache(flow_index, bounded_packet_budget);
    }

    const auto flow_metadata = selected_flow_metadata(flow_index);
    auto packet_source = make_selected_flow_packet_access_source_for_flow(flow_index);
    if (!flow_metadata.has_value() || !packet_source) {
        return {};
    }

    const auto flow_protocol = protocol_id(*flow_metadata);
    if (flow_protocol != ProtocolId::tcp && flow_protocol != ProtocolId::udp && flow_protocol != ProtocolId::arp) {
        return {};
    }

    if (flow_protocol == ProtocolId::tcp) {
        const auto retransmission_packets = suspected_tcp_retransmission_packet_indices(flow_index, bounded_packet_budget);
        prepare_selected_flow_tcp_payload_suppression(flow_index, retransmission_packets, bounded_packet_budget);
    }

    const auto settings_signature = current_selected_flow_stream_settings_signature();
    const auto suppression_signature = current_selected_flow_stream_suppression_signature(flow_index);
    const auto has_compatible_context = [&](const SelectedFlowStreamContext& context) {
        if (!context.valid ||
            context.flow_index != flow_index ||
            context.total_flow_packet_count != total_packets ||
            context.settings_signature.http_use_path_as_service_hint != settings_signature.http_use_path_as_service_hint ||
            context.settings_signature.use_possible_tls_quic != settings_signature.use_possible_tls_quic ||
            context.settings_signature.source_capture_accessible != settings_signature.source_capture_accessible ||
            context.suppression_signature.active != suppression_signature.active ||
            context.suppression_signature.flow_index != suppression_signature.flow_index ||
            context.suppression_signature.fingerprint != suppression_signature.fingerprint ||
            context.rows.size() != context.first_packet_indices.size() ||
            context.rows.size() != context.intra_packet_ordinals.size() ||
            context.rows.size() != context.stability_codes.size()) {
            return false;
        }

        return true;
    };

    const auto can_project_cached_prefix = [&](const SelectedFlowStreamContext& context) {
        if (!has_compatible_context(context) ||
            context.materialized_cumulative_item_limit < limit ||
            context.materialized_packet_window_count < bounded_packet_budget) {
            return false;
        }

        const auto projection_count = std::min(limit, context.rows.size());
        for (std::size_t index = 0U; index < projection_count; ++index) {
            for (const auto packet_index : context.rows[index].packet_indices) {
                const auto flow_packet_number = selected_flow_cached_packet_number(flow_index, packet_index);
                if (!flow_packet_number.has_value() || *flow_packet_number > bounded_packet_budget) {
                    return false;
                }
            }
        }

        return true;
    };

    if (selected_flow_stream_context_.has_value() &&
        can_project_cached_prefix(*selected_flow_stream_context_)) {
        return std::vector<StreamItemRow>(
            selected_flow_stream_context_->rows.begin(),
            selected_flow_stream_context_->rows.begin() + static_cast<std::ptrdiff_t>(std::min(limit, selected_flow_stream_context_->rows.size()))
        );
    }

    clear_selected_flow_stream_context();

    std::vector<BuiltStreamRow> built_rows {};
    if (const auto fresh_tls_rows = build_retained_tls_stream_items_bounded(
            *this,
            *flow_metadata,
            *packet_source,
            flow_index,
            bounded_packet_budget,
            limit,
            analysis_settings_);
        fresh_tls_rows.has_value()) {
        built_rows = std::move(fresh_tls_rows->rows);
    } else {
        built_rows = build_flow_stream_items_bounded(
            *this,
            *flow_metadata,
            *packet_source,
            flow_index,
            bounded_packet_budget,
            limit,
            analysis_settings_,
            true
        );
    }
    auto rows = project_built_stream_rows(built_rows, built_rows.size());

    SelectedFlowStreamContext context {};
    context.flow_index = flow_index;
    context.total_flow_packet_count = total_packets;
    context.materialized_packet_window_count = bounded_packet_budget;
    context.materialized_cumulative_item_limit = limit;
    context.rows = rows;
    context.first_packet_indices.reserve(built_rows.size());
    context.intra_packet_ordinals.reserve(built_rows.size());
    context.stability_codes.reserve(built_rows.size());
    std::map<std::uint64_t, std::uint32_t> ordinal_by_first_packet_index {};
    for (const auto& built_row : built_rows) {
        const auto first_packet_index = first_stream_packet_index(built_row);
        auto& ordinal = ordinal_by_first_packet_index[first_packet_index];
        context.first_packet_indices.push_back(first_packet_index);
        context.intra_packet_ordinals.push_back(ordinal);
        context.stability_codes.push_back(encode_stream_stability(built_row.stability));
        ++ordinal;
    }
    context.provisional_suffix_begin_index = first_unstable_stream_row_index(built_rows);
    context.committed_stable_row_count = std::min(context.provisional_suffix_begin_index, context.rows.size());
    context.tls_frontier = {};
    context.settings_signature = settings_signature;
    context.suppression_signature = suppression_signature;
    context.generation = ++selected_flow_stream_context_generation_;
    context.valid = true;
    context.has_pagination_lookahead = false;
    selected_flow_stream_context_ = std::move(context);

    return rows;
}
std::size_t CaptureSession::flow_stream_item_count(const std::size_t flow_index) const {
    return list_flow_stream_items(flow_index).size();
}

std::optional<std::vector<PacketRef>> CaptureSession::flow_packets(std::size_t flow_index) const {
    auto source = make_selected_flow_packet_access_source_for_flow(flow_index);
    if (!source) {
        return std::nullopt;
    }

    const auto merged_read = session_detail::read_selected_flow_merged_range(
        *source,
        0U,
        (std::numeric_limits<std::uint64_t>::max)()
    );
    if (!merged_read) {
        return std::nullopt;
    }

    std::vector<PacketRef> packets {};
    packets.reserve(merged_read.packets.size());
    for (const auto& merged_packet : merged_read.packets) {
        packets.push_back(merged_packet.packet);
    }
    return packets;
}

std::optional<PacketRef> CaptureSession::selected_flow_packet_at(
    const std::size_t flow_index,
    const std::uint64_t flow_packet_index
) const {
    if (const auto packet = selected_flow_cached_packet_at(flow_index, flow_packet_index); packet.has_value()) {
        return packet;
    }

    auto source = make_selected_flow_packet_access_source_for_flow(flow_index);
    if (!source) {
        return std::nullopt;
    }

    return connection_packet_at(
        *source,
        flow_packet_index
    );
}

std::optional<SelectedFlowPacketContext> CaptureSession::selected_flow_packet_context_at(
    const std::size_t flow_index,
    const std::uint64_t flow_packet_index
) const {
    auto source = make_selected_flow_packet_access_source_for_flow(flow_index);
    if (!source) {
        return std::nullopt;
    }

    return connection_packet_context_at(
        *source,
        flow_packet_index
    );
}

std::optional<SelectedFlowPacketContext> CaptureSession::selected_flow_packet_context_for_packet_index(
    const std::size_t flow_index,
    const std::uint64_t packet_index
) const {
    if (const auto* entry = find_selected_flow_packet_cache_entry(flow_index, packet_index); entry != nullptr) {
        if (entry->packet.packet_index == packet_index && entry->flow_local_packet_number > 0U) {
            return SelectedFlowPacketContext {
                .packet = entry->packet,
                .flow_packet_index = entry->flow_local_packet_number,
                .direction = entry->direction,
            };
        }
    }

    auto source = make_selected_flow_packet_access_source_for_flow(flow_index);
    if (!source) {
        return std::nullopt;
    }

    return find_packet_context_in_connection(*source, packet_index);
}

std::optional<std::uint64_t> CaptureSession::selected_flow_packet_number(
    const std::size_t flow_index,
    const std::uint64_t packet_index
) const {
    return selected_flow_cached_packet_number(flow_index, packet_index);
}

std::optional<std::uint64_t> CaptureSession::selected_flow_exact_packet_number(
    const std::size_t flow_index,
    const std::uint64_t packet_index
) const {
    const auto context = selected_flow_packet_context_for_packet_index(flow_index, packet_index);
    return context.has_value()
        ? std::optional<std::uint64_t> {context->flow_packet_index}
        : std::nullopt;
}

namespace {

[[nodiscard]] bool ensure_packet_marker_capacity(std::vector<std::uint8_t>& packet_selection, const std::uint64_t packet_index) {
    if (packet_index >= static_cast<std::uint64_t>(std::numeric_limits<std::size_t>::max())) {
        return false;
    }

    const auto required_size = static_cast<std::size_t>(packet_index + 1U);
    if (required_size > packet_selection.size()) {
        packet_selection.resize(required_size, 0U);
    }
    return true;
}

[[nodiscard]] bool ensure_packet_owner_capacity(std::vector<std::uint32_t>& packet_owner, const std::uint64_t packet_index) {
    if (packet_index >= static_cast<std::uint64_t>(std::numeric_limits<std::size_t>::max())) {
        return false;
    }

    const auto required_size = static_cast<std::size_t>(packet_index + 1U);
    if (required_size > packet_owner.size()) {
        packet_owner.resize(required_size, 0U);
    }
    return true;
}

[[nodiscard]] bool mark_packet_for_smart_export(std::vector<std::uint8_t>& packet_selection, const PacketRef& packet) {
    if (!ensure_packet_marker_capacity(packet_selection, packet.packet_index)) {
        return false;
    }

    packet_selection[static_cast<std::size_t>(packet.packet_index)] = 1U;
    return true;
}

[[nodiscard]] bool mark_packet_index_for_smart_export(
    std::vector<std::uint8_t>& packet_selection,
    const std::uint64_t packet_index
) {
    if (!ensure_packet_marker_capacity(packet_selection, packet_index)) {
        return false;
    }

    packet_selection[static_cast<std::size_t>(packet_index)] = 1U;
    return true;
}

[[nodiscard]] SmartPacketRetentionOptions retention_options(const SmartFlowExportRequest& request) {
    return SmartPacketRetentionOptions {
        .base_mode = request.base_mode,
        .first_n_packets = request.first_n_packets,
        .first_m_original_bytes = request.first_m_original_bytes,
        .include_last_packet = request.include_last_packet,
        .include_every_kth_packet_after_base = request.include_every_kth_packet_after_base,
        .every_kth_packet = request.every_kth_packet,
    };
}

[[nodiscard]] bool validate_smart_packet_retention_options(const SmartPacketRetentionOptions& options) {
    if (options.base_mode == SmartFlowExportBaseMode::first_n_packets && options.first_n_packets == 0U) {
        return false;
    }

    if (options.base_mode == SmartFlowExportBaseMode::first_m_original_bytes &&
        options.first_m_original_bytes == 0U) {
        return false;
    }

    if (options.base_mode != SmartFlowExportBaseMode::all_packets &&
        options.include_every_kth_packet_after_base &&
        options.every_kth_packet == 0U) {
        return false;
    }

    return true;
}

template <typename MarkSelectedPacketFn>
std::size_t visit_smart_export_base_prefix_packets(
    const std::vector<PacketRef>& flow_packets,
    const SmartPacketRetentionOptions& options,
    MarkSelectedPacketFn&& mark_selected_packet
) {
    switch (options.base_mode) {
    case SmartFlowExportBaseMode::all_packets:
        for (const auto& packet : flow_packets) {
            mark_selected_packet(packet);
        }
        return flow_packets.size();

    case SmartFlowExportBaseMode::first_n_packets: {
        const auto packet_count = static_cast<std::size_t>(
            std::min<std::uint64_t>(options.first_n_packets, static_cast<std::uint64_t>(flow_packets.size()))
        );
        for (std::size_t index = 0; index < packet_count; ++index) {
            mark_selected_packet(flow_packets[index]);
        }
        return packet_count;
    }

    case SmartFlowExportBaseMode::first_m_original_bytes: {
        std::uint64_t accumulated_bytes = 0U;
        std::size_t packet_count = 0U;
        for (const auto& packet : flow_packets) {
            mark_selected_packet(packet);
            accumulated_bytes += packet.original_length;
            ++packet_count;
            if (accumulated_bytes >= options.first_m_original_bytes) {
                break;
            }
        }
        return packet_count;
    }
    }

    return 0U;
}

template <typename MarkSelectedPacketFn>
void visit_smart_export_additional_packets(
    const std::vector<PacketRef>& flow_packets,
    const SmartPacketRetentionOptions& options,
    const std::size_t base_prefix_packet_count,
    MarkSelectedPacketFn&& mark_selected_packet
) {
    if (options.base_mode == SmartFlowExportBaseMode::all_packets || flow_packets.empty()) {
        return;
    }

    if (options.include_last_packet) {
        mark_selected_packet(flow_packets.back());
    }

    if (options.include_every_kth_packet_after_base && options.every_kth_packet > 0U) {
        const auto step = static_cast<std::size_t>(options.every_kth_packet);
        if (base_prefix_packet_count < flow_packets.size()) {
            for (std::size_t after_base_index = step; base_prefix_packet_count + after_base_index - 1U < flow_packets.size(); after_base_index += step) {
                const auto packet_index = base_prefix_packet_count + after_base_index - 1U;
                mark_selected_packet(flow_packets[packet_index]);
            }
        }
    }
}

template <typename VisitPacketFn>
bool visit_smart_export_flow_packets(
    const std::vector<PacketRef>& flow_packets,
    const SmartPacketRetentionOptions& options,
    VisitPacketFn&& visit_packet
) {
    if (flow_packets.empty()) {
        return true;
    }

    if (options.base_mode == SmartFlowExportBaseMode::all_packets) {
        for (const auto& packet : flow_packets) {
            if (!visit_packet(packet, true)) {
                return false;
            }
        }
        return true;
    }

    const auto include_every_kth = options.include_every_kth_packet_after_base && options.every_kth_packet > 0U;
    const auto every_kth_step = static_cast<std::size_t>(options.every_kth_packet);
    const auto packet_count = flow_packets.size();

    if (options.base_mode == SmartFlowExportBaseMode::first_n_packets) {
        const auto base_prefix_packet_count = static_cast<std::size_t>(
            std::min<std::uint64_t>(options.first_n_packets, static_cast<std::uint64_t>(packet_count))
        );
        for (std::size_t index = 0; index < packet_count; ++index) {
            bool selected = index < base_prefix_packet_count;
            if (!selected && options.include_last_packet && index + 1U == packet_count) {
                selected = true;
            }
            if (!selected && include_every_kth && index >= base_prefix_packet_count) {
                const auto after_base_index = index - base_prefix_packet_count + 1U;
                selected = (after_base_index % every_kth_step) == 0U;
            }
            if (!visit_packet(flow_packets[index], selected)) {
                return false;
            }
        }
        return true;
    }

    std::uint64_t accumulated_original_bytes = 0U;
    std::size_t base_prefix_packet_count = packet_count;
    bool base_prefix_complete = false;
    for (std::size_t index = 0; index < packet_count; ++index) {
        bool selected = false;
        if (!base_prefix_complete) {
            selected = true;
            accumulated_original_bytes += flow_packets[index].original_length;
            if (accumulated_original_bytes >= options.first_m_original_bytes) {
                base_prefix_complete = true;
                base_prefix_packet_count = index + 1U;
            }
        }
        if (!selected && options.include_last_packet && index + 1U == packet_count) {
            selected = true;
        }
        if (!selected && include_every_kth && base_prefix_complete && index >= base_prefix_packet_count) {
            const auto after_base_index = index - base_prefix_packet_count + 1U;
            selected = (after_base_index % every_kth_step) == 0U;
        }
        if (!visit_packet(flow_packets[index], selected)) {
            return false;
        }
    }
    return true;
}

struct FlowManifestCsvRow {
    std::uint32_t export_flow_id {0};
    std::filesystem::path output_path {};
    std::string family {};
    std::string transport {};
    std::string protocol {};
    std::string protocol_hint {};
    std::string protocol_path {};
    std::string src_ip {};
    std::uint16_t src_port {0};
    std::string dst_ip {};
    std::uint16_t dst_port {0};
    std::uint64_t packet_count {0};
    std::uint64_t captured_bytes {0};
    std::uint64_t original_bytes {0};
    std::string first_timestamp {};
    std::string last_timestamp {};
    std::uint64_t duration_us {0};
    std::uint64_t exported_packet_count {0};
    std::uint64_t exported_captured_bytes {0};
    std::uint64_t exported_original_bytes {0};
};

enum class FlowManifestCsvProfile {
    smart_export,
    all_flows_info,
};

constexpr std::string_view kSmartExportFlowManifestCsvHeader =
    "flow_id,file_name,family,transport,protocol,protocol_hint,src_ip,src_port,dst_ip,dst_port,"
    "packet_count,captured_bytes,original_bytes,first_timestamp,last_timestamp,duration_us,"
    "exported_packet_count,exported_captured_bytes,exported_original_bytes,protocol_path\n";

constexpr std::string_view kAllFlowsInfoCsvHeader =
    "flow_id,family,transport,protocol,protocol_hint,src_ip,src_port,dst_ip,dst_port,"
    "packet_count,captured_bytes,original_bytes,first_timestamp,last_timestamp,duration_us,protocol_path\n";

std::string escape_csv_field(std::string_view text) {
    const auto requires_quoting = std::any_of(text.begin(), text.end(), [](const char ch) {
        return ch == ',' || ch == '"' || ch == '\n' || ch == '\r' || ch == '\t' || ch == ' ';
    });
    if (!requires_quoting) {
        return std::string(text);
    }

    std::string escaped;
    escaped.reserve(text.size() + 2U);
    escaped.push_back('"');
    for (const auto ch : text) {
        if (ch == '"') {
            escaped.push_back('"');
        }
        escaped.push_back(ch);
    }
    escaped.push_back('"');
    return escaped;
}

std::string force_quote_csv_field(std::string_view text) {
    std::string escaped;
    escaped.reserve(text.size() + 2U);
    escaped.push_back('"');
    for (const auto ch : text) {
        if (ch == '"') {
            escaped.push_back('"');
        }
        escaped.push_back(ch);
    }
    escaped.push_back('"');
    return escaped;
}

std::string family_text(const FlowAddressFamily family) {
    switch (family) {
    case FlowAddressFamily::ipv4:
        return "IPv4";
    case FlowAddressFamily::ipv6:
        return "IPv6";
    }

    return "unknown";
}

std::string normalize_manifest_protocol(const FlowRow& row) {
    if (!row.protocol_hint.empty()) {
        return row.protocol_hint;
    }
    return "unknown";
}

std::string normalize_manifest_protocol_hint(const FlowRow& row) {
    if (!row.service_hint.empty()) {
        return row.service_hint;
    }
    return "unknown";
}

std::string format_manifest_timestamp(const PacketRef& packet) {
    std::ostringstream stream {};
    stream << packet.ts_sec << '.' << std::setw(6) << std::setfill('0') << packet.ts_usec;
    return stream.str();
}

std::uint64_t packet_timestamp_us(const PacketRef& packet) noexcept {
    return static_cast<std::uint64_t>(packet.ts_sec) * 1'000'000ULL + static_cast<std::uint64_t>(packet.ts_usec);
}

std::string normalize_protocol_path_for_csv(std::string_view text) {
    std::string single_line {};
    single_line.reserve(text.size());

    bool last_was_whitespace = false;
    for (const auto ch : text) {
        if (ch == '\r' || ch == '\n' || ch == '\t' || ch == ' ') {
            if (!last_was_whitespace) {
                single_line.push_back(' ');
                last_was_whitespace = true;
            }
            continue;
        }

        single_line.push_back(ch);
        last_was_whitespace = false;
    }

    while (!single_line.empty() && single_line.front() == ' ') {
        single_line.erase(single_line.begin());
    }
    while (!single_line.empty() && single_line.back() == ' ') {
        single_line.pop_back();
    }

    std::string compact {};
    compact.reserve(single_line.size());
    for (std::size_t index = 0; index < single_line.size(); ++index) {
        const auto ch = single_line[index];
        if (ch == ' ' &&
            index + 3U < single_line.size() &&
            single_line[index + 1U] == '-' &&
            single_line[index + 2U] == '>' &&
            single_line[index + 3U] == ' ') {
            compact += "->";
            index += 3U;
            continue;
        }

        compact.push_back(ch);
    }

    return compact;
}

std::string manifest_protocol_path_text(const CaptureState& state, const ProtocolPathId protocol_path_id) {
    if (protocol_path_id == kInvalidProtocolPathId || state.protocol_path_registry.find(protocol_path_id) == nullptr) {
        return {};
    }

    return normalize_protocol_path_for_csv(
        session_detail::build_protocol_path_presentation(state.protocol_path_registry, protocol_path_id).full_text
    );
}

std::string sanitize_filename_component(std::string_view component) {
    std::string sanitized {};
    sanitized.reserve(component.size());

    bool last_was_separator = false;
    for (const auto ch : component) {
        const auto unsigned_ch = static_cast<unsigned char>(ch);
        const bool is_ascii_alnum =
            (unsigned_ch >= static_cast<unsigned char>('0') && unsigned_ch <= static_cast<unsigned char>('9')) ||
            (unsigned_ch >= static_cast<unsigned char>('A') && unsigned_ch <= static_cast<unsigned char>('Z')) ||
            (unsigned_ch >= static_cast<unsigned char>('a') && unsigned_ch <= static_cast<unsigned char>('z'));
        const bool is_safe_symbol = unsigned_ch == static_cast<unsigned char>('_');
        const bool should_keep = is_ascii_alnum || is_safe_symbol;

        if (!should_keep) {
            if (!last_was_separator) {
                sanitized.push_back('_');
                last_was_separator = true;
            }
            continue;
        }

        sanitized.push_back(static_cast<char>(unsigned_ch));
        last_was_separator = false;
    }

    while (!sanitized.empty() && sanitized.front() == '_') {
        sanitized.erase(sanitized.begin());
    }
    while (!sanitized.empty() && sanitized.back() == '_') {
        sanitized.pop_back();
    }

    if (sanitized.empty()) {
        sanitized = "unknown";
    }

    constexpr std::size_t kMaxComponentLength = 32U;
    if (sanitized.size() > kMaxComponentLength) {
        sanitized.resize(kMaxComponentLength);
    }

    return sanitized;
}

std::string sanitize_filename_address_component(std::string_view component) {
    std::string sanitized {};
    sanitized.reserve(component.size());

    bool last_was_separator = false;
    for (const auto ch : component) {
        const auto unsigned_ch = static_cast<unsigned char>(ch);
        const bool is_ascii_alnum =
            (unsigned_ch >= static_cast<unsigned char>('0') && unsigned_ch <= static_cast<unsigned char>('9')) ||
            (unsigned_ch >= static_cast<unsigned char>('A') && unsigned_ch <= static_cast<unsigned char>('Z')) ||
            (unsigned_ch >= static_cast<unsigned char>('a') && unsigned_ch <= static_cast<unsigned char>('z'));
        const bool is_safe_symbol =
            unsigned_ch == static_cast<unsigned char>('_') ||
            unsigned_ch == static_cast<unsigned char>('.');
        const bool should_keep = is_ascii_alnum || is_safe_symbol;

        if (!should_keep) {
            if (!last_was_separator) {
                sanitized.push_back('_');
                last_was_separator = true;
            }
            continue;
        }

        sanitized.push_back(static_cast<char>(unsigned_ch));
        last_was_separator = false;
    }

    while (!sanitized.empty() && sanitized.front() == '_') {
        sanitized.erase(sanitized.begin());
    }
    while (!sanitized.empty() && sanitized.back() == '_') {
        sanitized.pop_back();
    }

    if (sanitized.empty()) {
        sanitized = "unknown";
    }

    if (sanitized.size() > 32U) {
        sanitized.resize(32U);
    }

    return sanitized;
}

std::filesystem::path build_smart_per_flow_output_path(const FlowRow& row, const std::uint32_t export_flow_id, const std::filesystem::path& output_directory) {
    std::ostringstream flow_id_stream {};
    flow_id_stream << std::setw(6) << std::setfill('0') << export_flow_id;

    const auto protocol = sanitize_filename_component(normalize_manifest_protocol(row));
    const auto hint = sanitize_filename_component(normalize_manifest_protocol_hint(row));
    const auto transport = sanitize_filename_component(row.protocol_text.empty() ? std::string("unknown") : row.protocol_text);
    const auto src_ip = sanitize_filename_address_component(row.address_a);
    const auto dst_ip = sanitize_filename_address_component(row.address_b);

    std::ostringstream file_name {};
    file_name << flow_id_stream.str()
              << '_' << protocol
              << '_' << hint
              << '_' << transport
              << '_' << src_ip
              << '_' << row.port_a
              << '-' << dst_ip
              << '_' << row.port_b
              << ".pcap";

    return output_directory / file_name.str();
}

std::optional<FlowManifestCsvRow> build_flow_manifest_csv_row(
    const CaptureState& state,
    const FlowRow& row,
    const std::uint32_t export_flow_id,
    std::span<const PacketRef> packets,
    const std::filesystem::path& output_path
) {
    if (packets.empty()) {
        return std::nullopt;
    }

    std::uint64_t captured_bytes = 0U;
    for (const auto& packet : packets) {
        captured_bytes += packet.captured_length;
    }

    const auto first_timestamp = packet_timestamp_us(packets.front());
    const auto last_timestamp = packet_timestamp_us(packets.back());

    return FlowManifestCsvRow {
        .export_flow_id = export_flow_id,
        .output_path = output_path,
        .family = family_text(row.family),
        .transport = row.protocol_text.empty() ? std::string("unknown") : row.protocol_text,
        .protocol = normalize_manifest_protocol(row),
        .protocol_hint = normalize_manifest_protocol_hint(row),
        .protocol_path = manifest_protocol_path_text(state, row.protocol_path_id),
        .src_ip = row.address_a,
        .src_port = row.port_a,
        .dst_ip = row.address_b,
        .dst_port = row.port_b,
        .packet_count = row.packet_count,
        .captured_bytes = captured_bytes,
        .original_bytes = row.total_bytes,
        .first_timestamp = format_manifest_timestamp(packets.front()),
        .last_timestamp = format_manifest_timestamp(packets.back()),
        .duration_us = last_timestamp >= first_timestamp ? last_timestamp - first_timestamp : 0U,
    };
}

std::string_view flow_manifest_csv_header(const FlowManifestCsvProfile profile) noexcept {
    switch (profile) {
    case FlowManifestCsvProfile::smart_export:
        return kSmartExportFlowManifestCsvHeader;
    case FlowManifestCsvProfile::all_flows_info:
        return kAllFlowsInfoCsvHeader;
    }

    return kSmartExportFlowManifestCsvHeader;
}

bool write_flow_manifest_csv_header(std::ostream& stream, const FlowManifestCsvProfile profile) {
    stream << flow_manifest_csv_header(profile);
    return stream.good();
}

bool write_flow_manifest_csv_row(
    std::ostream& stream,
    const FlowManifestCsvRow& row,
    const FlowManifestCsvProfile profile
) {
    stream << row.export_flow_id << ',';

    if (profile == FlowManifestCsvProfile::smart_export) {
        stream << escape_csv_field(row.output_path.filename().string()) << ',';
    }

    stream << escape_csv_field(row.family) << ','
           << escape_csv_field(row.transport) << ','
           << escape_csv_field(row.protocol) << ','
           << escape_csv_field(row.protocol_hint) << ','
           << escape_csv_field(row.src_ip) << ','
           << row.src_port << ','
           << escape_csv_field(row.dst_ip) << ','
           << row.dst_port << ','
           << row.packet_count << ','
           << row.captured_bytes << ','
           << row.original_bytes << ','
           << escape_csv_field(row.first_timestamp) << ','
           << escape_csv_field(row.last_timestamp) << ','
           << row.duration_us;

    if (profile == FlowManifestCsvProfile::smart_export) {
        stream << ','
               << row.exported_packet_count << ','
               << row.exported_captured_bytes << ','
               << row.exported_original_bytes;
    }

    stream << ','
           << force_quote_csv_field(row.protocol_path) << '\n';
    return stream.good();
}

bool write_flow_manifest_csv(
    const std::filesystem::path& output_path,
    std::span<const FlowManifestCsvRow> rows,
    const FlowManifestCsvProfile profile,
    std::string* out_error_text
) {
    std::ofstream stream {output_path, std::ios::binary | std::ios::trunc};
    if (!stream.is_open()) {
        if (out_error_text != nullptr) {
            *out_error_text = "Failed to create flows manifest CSV.";
        }
        return false;
    }

    if (!write_flow_manifest_csv_header(stream, profile)) {
        if (out_error_text != nullptr) {
            *out_error_text = "Failed to write flows manifest CSV.";
        }
        return false;
    }

    for (const auto& row : rows) {
        if (!write_flow_manifest_csv_row(stream, row, profile)) {
            if (out_error_text != nullptr) {
                *out_error_text = "Failed to write flows manifest CSV.";
            }
            return false;
        }
    }

    if (!stream.good()) {
        if (out_error_text != nullptr) {
            *out_error_text = "Failed to write flows manifest CSV.";
        }
        return false;
    }

    return true;
}

bool export_flow_info_csv_rows(
    const CaptureState& state,
    const AnalysisSettings& analysis_settings,
    const std::span<const ListedConnectionRef> connections,
    const std::span<const std::size_t> flow_indices,
    const std::filesystem::path& output_path,
    std::string* out_error_text
) {
    std::ofstream stream {output_path, std::ios::binary | std::ios::trunc};
    if (!stream.is_open()) {
        if (out_error_text != nullptr) {
            *out_error_text = "Failed to create flows manifest CSV.";
        }
        return false;
    }

    if (!write_flow_manifest_csv_header(stream, FlowManifestCsvProfile::all_flows_info)) {
        if (out_error_text != nullptr) {
            *out_error_text = "Failed to write flows manifest CSV.";
        }
        return false;
    }

    for (const auto flow_index : flow_indices) {
        if (flow_index >= connections.size()) {
            if (out_error_text != nullptr) {
                *out_error_text = "Failed to resolve flow info CSV row.";
            }
            return false;
        }

        const auto row = make_flow_row(flow_index, connections[flow_index], analysis_settings);
        if (!row.has_value()) {
            if (out_error_text != nullptr) {
                *out_error_text = "Failed to prepare flow info CSV row.";
            }
            return false;
        }

        const auto packets = connections[flow_index].family == FlowAddressFamily::ipv4
            ? collect_packets(*connections[flow_index].ipv4)
            : collect_packets(*connections[flow_index].ipv6);
        const auto manifest_row = build_flow_manifest_csv_row(
            state,
            *row,
            static_cast<std::uint32_t>(flow_index + 1U),
            std::span<const PacketRef>(packets),
            {}
        );
        if (!manifest_row.has_value()) {
            if (out_error_text != nullptr) {
                *out_error_text = "Failed to prepare flow info CSV row.";
            }
            return false;
        }

        if (!write_flow_manifest_csv_row(stream, *manifest_row, FlowManifestCsvProfile::all_flows_info)) {
            if (out_error_text != nullptr) {
                *out_error_text = "Failed to write flows manifest CSV.";
            }
            return false;
        }
    }

    if (!stream.good()) {
        if (out_error_text != nullptr) {
            *out_error_text = "Failed to write flows manifest CSV.";
        }
        return false;
    }

    return true;
}

[[nodiscard]] std::vector<PacketRef> collect_selected_smart_export_packets(
    const std::vector<PacketRef>& packets,
    const SmartPacketRetentionOptions& options
) {
    if (packets.empty()) {
        return {};
    }

    std::vector<PacketRef> selected_packets {};
    selected_packets.reserve(packets.size());
    visit_smart_export_flow_packets(packets, options, [&selected_packets](const PacketRef& packet, const bool selected) {
        if (selected) {
            selected_packets.push_back(packet);
        }
        return true;
    });
    return selected_packets;
}

[[nodiscard]] std::vector<std::uint64_t> collect_selected_smart_export_unrecognized_packet_indices(
    const std::vector<session_detail::UnrecognizedPacketMetadataRow>& rows,
    const SmartPacketRetentionOptions& options
) {
    if (rows.empty()) {
        return {};
    }

    if (options.base_mode == SmartFlowExportBaseMode::all_packets) {
        std::vector<std::uint64_t> selected_packet_indices {};
        selected_packet_indices.reserve(rows.size());
        for (const auto& row : rows) {
            selected_packet_indices.push_back(row.packet_index);
        }
        return selected_packet_indices;
    }

    std::vector<std::size_t> selected_indices {};
    selected_indices.reserve(rows.size());

    std::size_t base_prefix_packet_count = 0U;
    if (options.base_mode == SmartFlowExportBaseMode::first_n_packets) {
        base_prefix_packet_count = static_cast<std::size_t>(
            std::min<std::uint64_t>(options.first_n_packets, static_cast<std::uint64_t>(rows.size()))
        );
        for (std::size_t index = 0; index < base_prefix_packet_count; ++index) {
            selected_indices.push_back(index);
        }
    } else {
        std::uint64_t accumulated_original_bytes = 0U;
        for (std::size_t index = 0; index < rows.size(); ++index) {
            selected_indices.push_back(index);
            accumulated_original_bytes += rows[index].original_length;
            ++base_prefix_packet_count;
            if (accumulated_original_bytes >= options.first_m_original_bytes) {
                break;
            }
        }
    }

    if (options.include_last_packet) {
        selected_indices.push_back(rows.size() - 1U);
    }

    if (options.include_every_kth_packet_after_base && options.every_kth_packet > 0U && base_prefix_packet_count < rows.size()) {
        const auto step = static_cast<std::size_t>(options.every_kth_packet);
        for (std::size_t after_base_index = step; base_prefix_packet_count + after_base_index - 1U < rows.size(); after_base_index += step) {
            selected_indices.push_back(base_prefix_packet_count + after_base_index - 1U);
        }
    }

    std::sort(selected_indices.begin(), selected_indices.end());
    selected_indices.erase(std::unique(selected_indices.begin(), selected_indices.end()), selected_indices.end());

    std::vector<std::uint64_t> selected_packet_indices {};
    selected_packet_indices.reserve(selected_indices.size());
    for (const auto index : selected_indices) {
        selected_packet_indices.push_back(rows[index].packet_index);
    }
    return selected_packet_indices;
}

}  // namespace

bool CaptureSession::export_flow_to_pcap(std::size_t flow_index, const std::filesystem::path& output_path) const {
    return export_flows_to_pcap({flow_index}, output_path);
}

bool CaptureSession::export_flows_to_pcap(
    const std::vector<std::size_t>& flow_indices,
    const std::filesystem::path& output_path,
    const SmartSingleFileExportOptions& options
) const {
    if (!has_source_capture() || flow_indices.empty()) {
        return false;
    }

    std::vector<PacketRef> packets {};
    for (const auto flow_index : flow_indices) {
        const auto flowPackets = flow_packets(flow_index);
        if (!flowPackets.has_value()) {
            return false;
        }

        packets.insert(packets.end(), flowPackets->begin(), flowPackets->end());
    }

    if (packets.empty()) {
        return false;
    }

    std::sort(packets.begin(), packets.end(), [](const PacketRef& left, const PacketRef& right) {
        return left.packet_index < right.packet_index;
    });
    packets.erase(std::unique(packets.begin(), packets.end(), [](const PacketRef& left, const PacketRef& right) {
        return left.packet_index == right.packet_index;
    }), packets.end());

    FlowExportService service {};
    return service.export_packets_to_pcap(output_path, packets, capture_path(), options);
}

bool CaptureSession::export_smart_flows_to_pcap(
    const SmartFlowExportRequest& request,
    const std::filesystem::path& output_path
) const {
    std::string error_text {};
    return export_smart_flows_to_pcap(request, output_path, SmartSingleFileExportOptions {}, &error_text);
}

bool CaptureSession::export_smart_flows_to_pcap(
    const SmartFlowExportRequest& request,
    const std::filesystem::path& output_path,
    const SmartSingleFileExportOptions& options,
    std::string* out_error_text
) const {
    if (!has_source_capture() || request.flow_indices.empty()) {
        if (out_error_text != nullptr) {
            *out_error_text = "No source capture or no flows were selected for smart export.";
        }
        return false;
    }

    const auto retention = retention_options(request);
    if (!validate_smart_packet_retention_options(retention)) {
        if (out_error_text != nullptr) {
            *out_error_text = "Invalid smart export retention options.";
        }
        return false;
    }

    if (summary().packet_count == 0U) {
        if (out_error_text != nullptr) {
            *out_error_text = "No packets were selected for smart export.";
        }
        return false;
    }

    std::vector<std::uint8_t> packet_selection {};
    bool marked_any_packet = false;
    bool marking_ok = true;

    for (const auto flow_index : request.flow_indices) {
        const auto packets = flow_packets(flow_index);
        if (!packets.has_value()) {
            if (out_error_text != nullptr) {
                *out_error_text = "Failed to load packets for a selected flow during smart export.";
            }
            return false;
        }

        if (!visit_smart_export_flow_packets(*packets, retention, [&](const PacketRef& packet, const bool selected) {
            if (!selected) {
                return true;
            }

            if (!mark_packet_for_smart_export(packet_selection, packet)) {
                marking_ok = false;
                return false;
            }
            marked_any_packet = true;
            return true;
        })) {
            if (!marking_ok) {
                if (out_error_text != nullptr) {
                    *out_error_text = "Smart export packet selection exceeded internal limits.";
                }
                return false;
            }
        }
        if (!marking_ok) {
            if (out_error_text != nullptr) {
                *out_error_text = "Smart export packet selection exceeded internal limits.";
            }
            return false;
        }
    }

    if (!marked_any_packet) {
        if (out_error_text != nullptr) {
            *out_error_text = "No packets were selected for smart export.";
        }
        return false;
    }

    FlowExportService service {};
    return service.export_marked_packets_to_pcap(output_path, packet_selection, capture_path(), options, out_error_text);
}

bool CaptureSession::export_smart_packets_to_pcap(
    const SmartPacketListExportRequest& request,
    const std::filesystem::path& output_path
) const {
    if (!has_source_capture() || request.packet_indices.empty()) {
        return false;
    }

    if (!validate_smart_packet_retention_options(request.retention)) {
        return false;
    }

    auto normalized_packet_indices = request.packet_indices;
    std::sort(normalized_packet_indices.begin(), normalized_packet_indices.end());
    normalized_packet_indices.erase(
        std::unique(normalized_packet_indices.begin(), normalized_packet_indices.end()),
        normalized_packet_indices.end()
    );
    if (normalized_packet_indices.empty()) {
        return false;
    }

    std::vector<PacketRef> packets {};
    packets.reserve(normalized_packet_indices.size());
    for (const auto packet_index : normalized_packet_indices) {
        const auto packet = find_packet(static_cast<std::uint64_t>(packet_index));
        if (!packet.has_value()) {
            return false;
        }
        packets.push_back(*packet);
    }

    const auto selected_packets = collect_selected_smart_export_packets(packets, request.retention);
    if (selected_packets.empty()) {
        return false;
    }

    FlowExportService service {};
    return service.export_packets_to_pcap(output_path, selected_packets, capture_path());
}

bool CaptureSession::export_smart_unrecognized_packets_to_pcap(
    const SmartPacketRetentionOptions& options,
    const std::filesystem::path& output_path
) const {
    std::string error_text {};
    return export_smart_unrecognized_packets_to_pcap(options, output_path, SmartSingleFileExportOptions {}, &error_text);
}

bool CaptureSession::export_smart_unrecognized_packets_to_pcap(
    const SmartPacketRetentionOptions& options,
    const std::filesystem::path& output_path,
    const SmartSingleFileExportOptions& export_options,
    std::string* out_error_text
) const {
    if (!has_source_capture()) {
        if (out_error_text != nullptr) {
            *out_error_text = "No unrecognized packets available for smart export.";
        }
        return false;
    }

    auto source = make_unrecognized_packet_access_source_for_capture();
    if (!source) {
        if (out_error_text != nullptr) {
            *out_error_text = "No unrecognized packets available for smart export.";
        }
        return false;
    }

    const auto count_result = source->row_count();
    if (!count_result || count_result.row_count == 0U) {
        if (out_error_text != nullptr) {
            *out_error_text = "No unrecognized packets available for smart export.";
        }
        return false;
    }

    if (!validate_smart_packet_retention_options(options)) {
        if (out_error_text != nullptr) {
            *out_error_text = "Invalid smart export retention options.";
        }
        return false;
    }

    const auto metadata_result = source->read_metadata_range(0U, count_result.row_count);
    if (!metadata_result) {
        if (out_error_text != nullptr) {
            *out_error_text = "Failed to read unrecognized packet metadata for smart export.";
        }
        return false;
    }

    const auto selected_packet_indices = collect_selected_smart_export_unrecognized_packet_indices(
        metadata_result.rows,
        options
    );
    if (selected_packet_indices.empty()) {
        if (out_error_text != nullptr) {
            *out_error_text = "No packets were selected for smart export.";
        }
        return false;
    }

    std::vector<std::uint8_t> packet_selection {};
    for (const auto packet_index : selected_packet_indices) {
        if (!mark_packet_index_for_smart_export(packet_selection, packet_index)) {
            if (out_error_text != nullptr) {
                *out_error_text = "Smart export packet selection exceeded internal limits.";
            }
            return false;
        }
    }

    FlowExportService service {};
    return service.export_marked_packets_to_pcap(output_path, packet_selection, capture_path(), export_options, out_error_text);
}

bool CaptureSession::export_smart_flows_to_folder(
    const SmartFlowExportRequest& request,
    const std::filesystem::path& output_directory
) const {
    std::string error_text {};
    return export_smart_flows_to_folder(request, output_directory, SmartPerFlowExportOptions {}, &error_text);
}

bool CaptureSession::export_smart_flows_to_folder(
    const SmartFlowExportRequest& request,
    const std::filesystem::path& output_directory,
    const SmartPerFlowExportOptions& options,
    std::string* out_error_text
) const {
    if (!has_source_capture() || request.flow_indices.empty()) {
        if (out_error_text != nullptr) {
            *out_error_text = "No source capture or no flows were selected for per-flow smart export.";
        }
        return false;
    }

    const auto retention = retention_options(request);
    if (retention.base_mode == SmartFlowExportBaseMode::first_n_packets && retention.first_n_packets == 0U) {
        if (out_error_text != nullptr) {
            *out_error_text = "Per-flow smart export requires a positive packet count.";
        }
        return false;
    }

    if (retention.base_mode == SmartFlowExportBaseMode::first_m_original_bytes &&
        retention.first_m_original_bytes == 0U) {
        if (out_error_text != nullptr) {
            *out_error_text = "Per-flow smart export requires a positive original-byte limit.";
        }
        return false;
    }

    if (retention.base_mode != SmartFlowExportBaseMode::all_packets &&
        retention.include_every_kth_packet_after_base &&
        retention.every_kth_packet == 0U) {
        if (out_error_text != nullptr) {
            *out_error_text = "Per-flow smart export requires a positive K value.";
        }
        return false;
    }

    if (summary().packet_count == 0U) {
        if (out_error_text != nullptr) {
            *out_error_text = "No packets are available for per-flow smart export.";
        }
        return false;
    }

    if (request.flow_indices.size() > static_cast<std::size_t>(std::numeric_limits<std::uint32_t>::max() - 1U)) {
        if (out_error_text != nullptr) {
            *out_error_text = "Too many flows were selected for per-flow smart export.";
        }
        return false;
    }

    if (options.buffer_budget_bytes == 0U) {
        if (out_error_text != nullptr) {
            *out_error_text = "Per-flow smart export buffer budget must be at least 1 byte.";
        }
        return false;
    }

    std::error_code filesystem_error {};
    std::filesystem::create_directories(output_directory, filesystem_error);
    if (filesystem_error) {
        if (out_error_text != nullptr) {
            *out_error_text = "Failed to create destination folder for per-flow smart export.";
        }
        return false;
    }

    const auto listed_flows = list_flows();
    std::vector<std::uint32_t> packet_owner {};
    std::vector<PerFlowExportTarget> targets {};
    std::vector<FlowManifestCsvRow> manifest_rows {};
    targets.reserve(request.flow_indices.size());
    manifest_rows.reserve(request.flow_indices.size());

    const auto total_selected_flows = static_cast<std::uint64_t>(request.flow_indices.size());
    std::uint64_t processed_selected_flows = 0U;
    constexpr std::size_t kPreparationCancellationCheckPacketInterval = 4096U;
    if (options.progress_callback) {
        options.progress_callback(SmartPerFlowExportProgress {
            .phase = SmartPerFlowExportPhase::preparing,
            .packets_processed = 0U,
            .total_packets_to_scan = total_selected_flows,
            .exported_packets_written = 0U,
        });
    }

    std::uint32_t next_export_flow_id = 1U;
    for (const auto flow_index : request.flow_indices) {
        if (options.cancel_requested && options.cancel_requested()) {
            if (out_error_text != nullptr) {
                *out_error_text = "Smart export cancelled by user.";
            }
            return false;
        }

        const auto listed_row = std::find_if(listed_flows.begin(), listed_flows.end(), [flow_index](const FlowRow& row) {
            return row.index == flow_index;
        });
        if (listed_row == listed_flows.end()) {
            if (out_error_text != nullptr) {
                *out_error_text = "Failed to resolve a selected flow for per-flow smart export.";
            }
            return false;
        }

        const auto packets = flow_packets(flow_index);
        if (!packets.has_value() || packets->empty()) {
            if (out_error_text != nullptr) {
                *out_error_text = "Failed to load packets for a selected flow during per-flow smart export.";
            }
            return false;
        }

        const auto& row = *listed_row;
        const auto output_path = build_smart_per_flow_output_path(row, next_export_flow_id, output_directory);
        const auto manifest_row = build_flow_manifest_csv_row(
            state_,
            row,
            next_export_flow_id,
            std::span<const PacketRef>(packets->data(), packets->size()),
            output_path
        );
        if (!manifest_row.has_value()) {
            if (out_error_text != nullptr) {
                *out_error_text = "Failed to prepare manifest metadata for a selected flow during per-flow smart export.";
            }
            return false;
        }

        manifest_rows.push_back(*manifest_row);
        targets.push_back(PerFlowExportTarget {
            .export_flow_id = next_export_flow_id,
            .output_path = manifest_rows.back().output_path,
        });

        bool ownership_ok = true;
        bool cancelled = false;
        std::size_t packets_since_cancel_check = 0U;
        auto mark_owned_packet = [&packet_owner, &manifest = manifest_rows.back(), &ownership_ok](const PacketRef& packet) {
            if (!ensure_packet_owner_capacity(packet_owner, packet.packet_index)) {
                ownership_ok = false;
                return;
            }

            auto& owner = packet_owner[static_cast<std::size_t>(packet.packet_index)];
            if (owner == 0U) {
                owner = manifest.export_flow_id;
                ++manifest.exported_packet_count;
                manifest.exported_captured_bytes += packet.captured_length;
                manifest.exported_original_bytes += packet.original_length;
            }
            if (owner != manifest.export_flow_id) {
                ownership_ok = false;
            }
        };

        if (!visit_smart_export_flow_packets(*packets, retention, [&](const PacketRef& packet, const bool selected) {
            if (selected) {
                mark_owned_packet(packet);
            }
            if (!ownership_ok) {
                return false;
            }

            ++packets_since_cancel_check;
            if (options.cancel_requested &&
                packets_since_cancel_check >= kPreparationCancellationCheckPacketInterval &&
                options.cancel_requested()) {
                cancelled = true;
                return false;
            }
            return true;
        })) {
            if (cancelled) {
                if (out_error_text != nullptr) {
                    *out_error_text = "Smart export cancelled by user.";
                }
                return false;
            }
        }
        if (!ownership_ok) {
            if (out_error_text != nullptr) {
                *out_error_text = "Per-flow smart export was interrupted by an internal ownership/state error.";
            }
            return false;
        }

        if (manifest_rows.back().exported_packet_count == 0U) {
            if (out_error_text != nullptr) {
                *out_error_text = "Per-flow smart export selected zero packets for one of the chosen flows.";
            }
            return false;
        }

        ++processed_selected_flows;
        if (options.progress_callback) {
            options.progress_callback(SmartPerFlowExportProgress {
                .phase = SmartPerFlowExportPhase::preparing,
                .packets_processed = processed_selected_flows,
                .total_packets_to_scan = total_selected_flows,
                .exported_packets_written = 0U,
            });
        }

        ++next_export_flow_id;
    }

    if (options.cancel_requested && options.cancel_requested()) {
        if (out_error_text != nullptr) {
            *out_error_text = "Smart export cancelled by user.";
        }
        return false;
    }

    FlowExportService service {};
    const PerFlowExportOptions export_options {
        .buffer_budget_bytes = options.buffer_budget_bytes,
        .max_open_file_handles = 64U,
        .progress_callback = [callback = options.progress_callback](const PerFlowExportProgress& progress) {
            if (callback) {
                callback(SmartPerFlowExportProgress {
                    .phase = SmartPerFlowExportPhase::writing,
                    .packets_processed = progress.packets_processed,
                    .total_packets_to_scan = progress.total_packets_to_scan,
                    .exported_packets_written = progress.exported_packets_written,
                });
            }
        },
        .cancel_requested = options.cancel_requested,
    };
    if (!service.export_owned_packets_to_pcaps(targets, packet_owner, capture_path(), export_options, out_error_text)) {
        return false;
    }

    if (options.cancel_requested && options.cancel_requested()) {
        if (out_error_text != nullptr) {
            *out_error_text = "Smart export cancelled by user.";
        }
        return false;
    }

    return write_flow_manifest_csv(
        output_directory / "flows_manifest.csv",
        manifest_rows,
        FlowManifestCsvProfile::smart_export,
        out_error_text
    );
}

bool CaptureSession::export_all_flows_info_csv(const std::filesystem::path& output_path) const {
    return export_all_flows_info_csv(output_path, nullptr);
}

bool CaptureSession::export_flows_info_csv(
    const std::span<const std::size_t> flow_indices,
    const std::filesystem::path& output_path
) const {
    return export_flows_info_csv(flow_indices, output_path, nullptr);
}

bool CaptureSession::export_protocol_path_tree_text(
    const ProtocolPathStatisticsMode mode,
    const std::filesystem::path& output_path,
    const session_detail::TextExportOverwritePolicy overwrite_policy,
    std::string* out_error_text
) const {
    if (!has_capture()) {
        if (out_error_text != nullptr) {
            *out_error_text = "No capture is open.";
        }
        return false;
    }

    const auto summary = protocol_path_summary(mode);
    if (summary.status != ProtocolPathStatisticsStatus::ok) {
        if (out_error_text != nullptr) {
            *out_error_text = summary.status == ProtocolPathStatisticsStatus::non_terminal_ip_metadata_unavailable
                ? "Non-terminal IP metadata was not retained because it was ignored when this capture was imported."
                : "Non-terminal IP context metadata is missing or inconsistent.";
        }
        return false;
    }

    return session_detail::export_protocol_path_tree_text(
        summary,
        output_path,
        overwrite_policy,
        out_error_text
    );
}

bool CaptureSession::export_all_flows_info_csv(
    const std::filesystem::path& output_path,
    std::string* out_error_text
) const {
    if (uses_v16_storage()) {
        std::vector<std::size_t> flow_indices(v16_storage_->flows.size());
        for (std::size_t index = 0; index < flow_indices.size(); ++index) {
            flow_indices[index] = index;
        }
        return export_flows_info_csv(flow_indices, output_path, out_error_text);
    }

    const auto& connections = listed_connections();
    std::vector<std::size_t> flow_indices {};
    flow_indices.resize(connections.size());
    for (std::size_t index = 0; index < connections.size(); ++index) {
        flow_indices[index] = index;
    }

    return export_flow_info_csv_rows(
        state_,
        analysis_settings_,
        connections,
        flow_indices,
        output_path,
        out_error_text
    );
}

bool CaptureSession::export_flows_info_csv(
    const std::span<const std::size_t> flow_indices,
    const std::filesystem::path& output_path,
    std::string* out_error_text
) const {
    if (uses_v16_storage()) {
        std::ofstream stream {output_path, std::ios::binary | std::ios::trunc};
        if (!stream.is_open()) {
            if (out_error_text != nullptr) {
                *out_error_text = "Failed to create flows manifest CSV.";
            }
            return false;
        }
        if (!write_flow_manifest_csv_header(stream, FlowManifestCsvProfile::all_flows_info)) {
            if (out_error_text != nullptr) {
                *out_error_text = "Failed to write flows manifest CSV.";
            }
            return false;
        }

        for (const auto flow_index : flow_indices) {
            const auto row = flow_row(flow_index);
            const auto packets = flow_packets(flow_index);
            if (!row.has_value() || !packets.has_value()) {
                if (out_error_text != nullptr) {
                    *out_error_text = "Failed to prepare flow info CSV row.";
                }
                return false;
            }
            const auto manifest_row = build_flow_manifest_csv_row(
                state_,
                *row,
                static_cast<std::uint32_t>(flow_index + 1U),
                std::span<const PacketRef>(packets->data(), packets->size()),
                {}
            );
            if (!manifest_row.has_value() ||
                !write_flow_manifest_csv_row(stream, *manifest_row, FlowManifestCsvProfile::all_flows_info)) {
                if (out_error_text != nullptr) {
                    *out_error_text = "Failed to write flows manifest CSV.";
                }
                return false;
            }
        }

        if (!stream.good()) {
            if (out_error_text != nullptr) {
                *out_error_text = "Failed to write flows manifest CSV.";
            }
            return false;
        }
        return true;
    }

    return export_flow_info_csv_rows(
        state_,
        analysis_settings_,
        listed_connections(),
        flow_indices,
        output_path,
        out_error_text
    );
}

std::optional<PacketRef> CaptureSession::find_packet(std::uint64_t packet_index) const {
    if (uses_v16_storage()) {
        const auto lookup = lookup_source_packet(packet_index);
        return lookup.status == SourcePacketLookupStatus::found ? lookup.packet : std::nullopt;
    }
    return find_packet_in_state_metadata(state_, packet_index);
}

SourcePacketLookupResult CaptureSession::lookup_source_packet(const std::uint64_t packet_index) const {
    const auto total_packet_count = state_.packet_statistics.total_packet_count != 0U
        ? state_.packet_statistics.total_packet_count
        : state_.summary.packet_count;
    if (packet_index >= total_packet_count) {
        return SourcePacketLookupResult {
            .status = SourcePacketLookupStatus::out_of_range,
        };
    }

    if (!source_capture_accessible()) {
        return SourcePacketLookupResult {
            .status = SourcePacketLookupStatus::source_unavailable,
        };
    }

    if (uses_v16_storage()) {
        session_detail::CaptureIndexV16PacketLocatorAccessSource locator_source {
            v16_storage_->index_path,
            v16_storage_->metadata
        };
        const auto lookup = locator_source.lookup(packet_index);
        if (!lookup) {
            return SourcePacketLookupResult {
                .status = lookup.status == session_detail::PacketLocatorAccessStatus::not_found
                    ? SourcePacketLookupStatus::out_of_range
                    : SourcePacketLookupStatus::locator_unavailable,
            };
        }
        if (!lookup.entry.has_value()) {
            return SourcePacketLookupResult {
                .status = SourcePacketLookupStatus::locator_unavailable,
            };
        }
        std::vector<CapturePacketLocatorEntry> locator {*lookup.entry};
        return find_packet_in_source_capture(
            source_info_,
            source_capture_path_,
            locator,
            packet_index
        );
    }

    if (state_.packet_locator.empty()) {
        return SourcePacketLookupResult {
            .status = SourcePacketLookupStatus::locator_unavailable,
        };
    }

    return find_packet_in_source_capture(
        source_info_,
        source_capture_path_,
        state_.packet_locator,
        packet_index
    );
}

bool CaptureSession::is_unrecognized_packet_index(const std::uint64_t packet_index) const {
    auto source = make_unrecognized_packet_access_source_for_capture();
    if (!source) {
        return false;
    }
    const auto lookup = source->find_packet_index(packet_index);
    return lookup && lookup.row.has_value();
}

std::optional<PacketOwnershipContext> CaptureSession::resolve_packet_ownership_context(
    const std::uint64_t packet_index
) const {
    if (uses_v16_storage()) {
        const auto packet = find_packet(packet_index);
        if (!packet.has_value()) {
            return std::nullopt;
        }
        return PacketOwnershipContext {
            .packet = *packet,
            .flow_index = std::nullopt,
            .flow_packet_index = std::nullopt,
            .direction = std::nullopt,
        };
    }

    const auto& connections = listed_connections();
    for (std::size_t flow_index = 0U; flow_index < connections.size(); ++flow_index) {
        const auto packet_context = find_packet_context_in_connection(
            make_selected_flow_packet_access_source(connections[flow_index]),
            packet_index
        );
        if (packet_context.has_value()) {
            return PacketOwnershipContext {
                .packet = packet_context->packet,
                .flow_index = flow_index,
                .flow_packet_index = packet_context->flow_packet_index,
                .direction = packet_context->direction,
            };
        }
    }

    const auto unrecognized_packet = std::find_if(
        state_.unrecognized_packets.begin(),
        state_.unrecognized_packets.end(),
        [packet_index](const UnrecognizedPacketRecord& record) {
            return record.packet.packet_index == packet_index;
        }
    );
    if (unrecognized_packet == state_.unrecognized_packets.end()) {
        return std::nullopt;
    }

    return PacketOwnershipContext {
        .packet = unrecognized_packet->packet,
        .flow_index = std::nullopt,
        .flow_packet_index = std::nullopt,
        .direction = std::nullopt,
    };
}

namespace {

std::string yes_no(const bool value) {
    return value ? "Yes" : "No";
}

std::string format_path_for_diagnostics(const std::filesystem::path& path) {
    return path.empty() ? "Unavailable" : path.string();
}

std::string input_type_text(const CaptureSession& session) {
    if (session.opened_from_index()) {
        return "PcapFlowLab Index";
    }

    switch (session.source_info().format) {
    case CaptureSourceFormat::classic_pcap:
        return "PCAP";
    case CaptureSourceFormat::pcapng:
        return "PCAPNG";
    case CaptureSourceFormat::unknown:
    default:
        return "Unknown";
    }
}

void append_diagnostics_field(
    SessionDiagnosticsSection& section,
    std::string name,
    std::string value
) {
    section.fields.push_back(SessionDiagnosticsField {
        .name = std::move(name),
        .value = std::move(value),
    });
}

void append_diagnostics_field(
    SessionDiagnosticsSection& section,
    std::string name,
    const std::uint64_t value
) {
    append_diagnostics_field(section, std::move(name), std::to_string(value));
}

}  // namespace

CaptureStorageSummary CaptureSession::storage_summary() const {
    CaptureStorageSummary summary {};
    if (uses_v16_storage()) {
        const auto& statistics = v16_storage_->fast_statistics_tier.capture_statistics_snapshot;
        summary.ipv4_connection_count = static_cast<std::uint64_t>(v16_storage_->metadata.ipv4_connections.size());
        summary.ipv6_connection_count = static_cast<std::uint64_t>(v16_storage_->metadata.ipv6_connections.size());
        summary.flow_count = statistics.total_flow_count;
        summary.total_packets_seen = statistics.total_packet_count;
        summary.unrecognized_packets = statistics.unrecognized_packet_count;
        summary.recognized_packets = summary.total_packets_seen >= summary.unrecognized_packets
            ? summary.total_packets_seen - summary.unrecognized_packets
            : 0U;
        summary.connection_packet_refs = 0U;
        for (const auto& descriptor : v16_storage_->metadata.packetref_directory) {
            summary.connection_packet_refs += descriptor.packet_count;
        }
        summary.unrecognized_packet_refs = summary.unrecognized_packets;
        summary.unique_protocol_paths = static_cast<std::uint64_t>(
            v16_storage_->fast_statistics_tier.protocol_path_registry.size()
        );
        for (const auto& path : v16_storage_->fast_statistics_tier.protocol_path_registry.paths()) {
            const auto path_depth = static_cast<std::uint64_t>(path.size());
            summary.protocol_path_layers_total += path_depth;
            summary.protocol_path_max_depth = std::max(summary.protocol_path_max_depth, path_depth);
        }
        summary.sizeof_packet_ref = static_cast<std::uint64_t>(sizeof(PacketRef));
        summary.sizeof_unrecognized_packet_record = static_cast<std::uint64_t>(sizeof(UnrecognizedPacketRecord));
        summary.sizeof_layer_key = static_cast<std::uint64_t>(sizeof(LayerKey));
        summary.approx_connection_packet_ref_bytes =
            summary.connection_packet_refs * kCaptureIndexV16PacketRefEncodedStrideBytes;
        summary.approx_unrecognized_record_bytes =
            summary.unrecognized_packets * kCaptureIndexV16UnrecognizedDirectoryEncodedStrideBytes;
        for (const auto& section : v16_storage_->metadata.unrecognized_reason_sections) {
            summary.approx_unrecognized_reason_text_bytes += section.payload_size;
        }
        summary.approx_protocol_path_layer_payload_bytes =
            summary.protocol_path_layers_total * summary.sizeof_layer_key * 2U;
        return summary;
    }

    summary.ipv4_connection_count = static_cast<std::uint64_t>(state_.ipv4_connections.size());
    summary.ipv6_connection_count = static_cast<std::uint64_t>(state_.ipv6_connections.size());
    summary.flow_count = state_.summary.flow_count;
    summary.recognized_packets = state_.summary.packet_count;
    summary.unrecognized_packets = static_cast<std::uint64_t>(state_.unrecognized_packets.size());
    summary.total_packets_seen = summary.recognized_packets + summary.unrecognized_packets;
    summary.unrecognized_packet_refs = summary.unrecognized_packets;

    for (const auto* connection : state_.ipv4_connections.list()) {
        append_connection_storage_summary(*connection, summary);
    }
    for (const auto* connection : state_.ipv6_connections.list()) {
        append_connection_storage_summary(*connection, summary);
    }

    summary.unique_protocol_paths = static_cast<std::uint64_t>(state_.protocol_path_registry.size());
    for (const auto& path : state_.protocol_path_registry.paths()) {
        const auto path_depth = static_cast<std::uint64_t>(path.size());
        summary.protocol_path_layers_total += path_depth;
        summary.protocol_path_max_depth = std::max(summary.protocol_path_max_depth, path_depth);
    }

    summary.sizeof_packet_ref = static_cast<std::uint64_t>(sizeof(PacketRef));
    summary.sizeof_unrecognized_packet_record = static_cast<std::uint64_t>(sizeof(UnrecognizedPacketRecord));
    summary.sizeof_layer_key = static_cast<std::uint64_t>(sizeof(LayerKey));

    summary.approx_connection_packet_ref_bytes = summary.connection_packet_refs * summary.sizeof_packet_ref;
    summary.approx_unrecognized_record_bytes =
        summary.unrecognized_packets * summary.sizeof_unrecognized_packet_record;
    for (const auto& record : state_.unrecognized_packets) {
        summary.approx_unrecognized_reason_text_bytes += static_cast<std::uint64_t>(record.reason_text.size());
    }
    summary.approx_protocol_path_layer_payload_bytes =
        summary.protocol_path_layers_total * summary.sizeof_layer_key * 2U;

    return summary;
}

SessionDiagnosticsSnapshot CaptureSession::diagnostics_snapshot() const {
    SessionDiagnosticsSnapshot snapshot {};
    snapshot.has_capture = has_capture();

    if (!has_capture()) {
        snapshot.sections.push_back(SessionDiagnosticsSection {
            .title = "Session",
            .fields = {
                SessionDiagnosticsField {
                    .name = "State",
                    .value = "No capture loaded.",
                },
            },
        });
        snapshot.sections.push_back(SessionDiagnosticsSection {
            .title = "Source Capture",
            .fields = {
                SessionDiagnosticsField {
                    .name = "State",
                    .value = "No capture loaded.",
                },
            },
        });
        snapshot.sections.push_back(SessionDiagnosticsSection {
            .title = "Capture",
            .fields = {
                SessionDiagnosticsField {
                    .name = "State",
                    .value = "No capture loaded.",
                },
            },
        });
        snapshot.sections.push_back(SessionDiagnosticsSection {
            .title = "Storage",
            .fields = {
                SessionDiagnosticsField {
                    .name = "State",
                    .value = "No capture loaded.",
                },
            },
        });
        return snapshot;
    }

    const auto storage = storage_summary();

    SessionDiagnosticsSection session_section {
        .title = "Session",
    };
    append_diagnostics_field(session_section, "Current input path", format_path_for_diagnostics(input_path()));
    append_diagnostics_field(session_section, "Input type", input_type_text(*this));
    append_diagnostics_field(session_section, "Input file size", input_file_size());
    append_diagnostics_field(session_section, "Opened from index", yes_no(opened_from_index()));
    append_diagnostics_field(session_section, "Completeness", is_partial_open() ? "Partial import/open" : "Complete");
    if (is_partial_open() && partial_open_failure().has_details()) {
        const auto& failure = partial_open_failure();
        if (!failure.reason.empty()) {
            append_diagnostics_field(session_section, "Partial reason", failure.reason);
        }
        if (opened_from_index()) {
            append_diagnostics_field(session_section, "Partial packets processed", "Not available in index");
            append_diagnostics_field(session_section, "Partial bytes processed", "Not available in index");
        } else {
            append_diagnostics_field(session_section, "Partial packets processed", failure.packets_processed);
            append_diagnostics_field(session_section, "Partial bytes processed", failure.bytes_processed);
        }
    }
    append_diagnostics_field(
        session_section,
        "Index revision",
        opened_from_index() ? std::to_string(kCaptureIndexVersion) : "Not applicable"
    );
    snapshot.sections.push_back(std::move(session_section));

    SessionDiagnosticsSection source_section {
        .title = "Source Capture",
    };
    append_diagnostics_field(source_section, "Source available", yes_no(source_capture_accessible()));
    append_diagnostics_field(source_section, "Active source path", format_path_for_diagnostics(attached_source_capture_path()));
    append_diagnostics_field(source_section, "Expected source path", format_path_for_diagnostics(expected_source_capture_path()));
    snapshot.sections.push_back(std::move(source_section));

    SessionDiagnosticsSection capture_section {
        .title = "Capture",
    };
    append_diagnostics_field(capture_section, "Total packets", storage.total_packets_seen);
    append_diagnostics_field(capture_section, "Flows", storage.flow_count);
    append_diagnostics_field(capture_section, "IPv4 connection count", storage.ipv4_connection_count);
    append_diagnostics_field(capture_section, "IPv6 connection count", storage.ipv6_connection_count);
    append_diagnostics_field(capture_section, "Recognized packets", storage.recognized_packets);
    append_diagnostics_field(capture_section, "Unrecognized packets", storage.unrecognized_packets);
    append_diagnostics_field(capture_section, "Unique Protocol Paths", storage.unique_protocol_paths);
    append_diagnostics_field(capture_section, "Protocol Path total layer count", storage.protocol_path_layers_total);
    append_diagnostics_field(capture_section, "Maximum Protocol Path depth", storage.protocol_path_max_depth);
    snapshot.sections.push_back(std::move(capture_section));

    SessionDiagnosticsSection storage_section {
        .title = "Storage",
    };
    append_diagnostics_field(
        storage_section,
        "Storage mode",
        uses_v16_storage() ? "v16 lazy-index-backed session" : "resident/raw-capture session"
    );
    append_diagnostics_field(storage_section, "Connection PacketRef count", storage.connection_packet_refs);
    append_diagnostics_field(storage_section, "Unrecognized PacketRef count", storage.unrecognized_packet_refs);
    append_diagnostics_field(storage_section, "sizeof(PacketRef)", storage.sizeof_packet_ref);
    append_diagnostics_field(storage_section, "sizeof(UnrecognizedPacketRecord)", storage.sizeof_unrecognized_packet_record);
    append_diagnostics_field(storage_section, "sizeof(LayerKey)", storage.sizeof_layer_key);
    const auto v16_backed = uses_v16_storage();
    append_diagnostics_field(
        storage_section,
        v16_backed ? "Encoded connection PacketRef bytes in index" : "Approximate resident connection PacketRef bytes",
        storage.approx_connection_packet_ref_bytes
    );
    append_diagnostics_field(
        storage_section,
        v16_backed ? "Encoded unrecognized record bytes in index" : "Approximate resident unrecognized record bytes",
        storage.approx_unrecognized_record_bytes
    );
    append_diagnostics_field(
        storage_section,
        "Approximate unrecognized reason text bytes",
        storage.approx_unrecognized_reason_text_bytes
    );
    append_diagnostics_field(
        storage_section,
        "Approximate Protocol Path layer payload bytes",
        storage.approx_protocol_path_layer_payload_bytes
    );
    append_diagnostics_field(
        storage_section,
        "Estimate note",
        v16_backed
            ? "Encoded index byte estimates describe persisted v16 payloads, not process memory consumption."
            : "Resident estimates exclude allocator, hash-node, and transient UI/frontend copy overhead."
    );
    snapshot.sections.push_back(std::move(storage_section));

    if (uses_v16_storage()) {
        SessionDiagnosticsSection topology_section {
            .title = "v16 Runtime Topology",
        };
        append_diagnostics_field(
            topology_section,
            "IPv4 connection metadata rows",
            static_cast<std::uint64_t>(v16_storage_->metadata.ipv4_connections.size())
        );
        append_diagnostics_field(
            topology_section,
            "IPv6 connection metadata rows",
            static_cast<std::uint64_t>(v16_storage_->metadata.ipv6_connections.size())
        );
        append_diagnostics_field(
            topology_section,
            "Protocol-path membership rows",
            static_cast<std::uint64_t>(v16_storage_->metadata.protocol_path_membership.size())
        );
        append_diagnostics_field(
            topology_section,
            "PacketRef directory entries",
            static_cast<std::uint64_t>(v16_storage_->metadata.packetref_directory.size())
        );
        append_diagnostics_field(
            topology_section,
            "PacketRef detail section count",
            static_cast<std::uint64_t>(v16_storage_->metadata.packetref_detail_sections.size())
        );
        append_diagnostics_field(
            topology_section,
            "Unrecognized directory section count",
            static_cast<std::uint64_t>(v16_storage_->metadata.unrecognized_directory_sections.size())
        );
        append_diagnostics_field(
            topology_section,
            "Unrecognized reason section count",
            static_cast<std::uint64_t>(v16_storage_->metadata.unrecognized_reason_sections.size())
        );
        append_diagnostics_field(
            topology_section,
            "Packet locator section count",
            static_cast<std::uint64_t>(v16_storage_->metadata.packet_locator_sections.size())
        );
        append_diagnostics_field(
            topology_section,
            "Canonical runtime flow catalog count",
            static_cast<std::uint64_t>(v16_storage_->flows.size())
        );
        append_diagnostics_field(
            topology_section,
            "Lazy detail payloads read for diagnostics",
            "No"
        );
        snapshot.sections.push_back(std::move(topology_section));
    }

    if (const auto cache = selected_flow_packet_cache_info(); cache.has_value()) {
        SessionDiagnosticsSection cache_section {
            .title = "Selected-flow Cache",
        };
        append_diagnostics_field(cache_section, "Flow index", static_cast<std::uint64_t>(cache->flow_index));
        append_diagnostics_field(
            cache_section,
            "Cached packet window count",
            static_cast<std::uint64_t>(cache->cached_packet_window_count)
        );
        append_diagnostics_field(
            cache_section,
            "Cached packet contribution count",
            static_cast<std::uint64_t>(cache->cached_packet_contribution_count)
        );
        append_diagnostics_field(cache_section, "Total cached bytes", static_cast<std::uint64_t>(cache->total_cached_bytes));
        append_diagnostics_field(cache_section, "Limit reached", yes_no(cache->limit_reached));
        append_diagnostics_field(cache_section, "Window fully cached", yes_no(cache->window_fully_cached));
        snapshot.sections.push_back(std::move(cache_section));
    } else {
        snapshot.sections.push_back(SessionDiagnosticsSection {
            .title = "Selected-flow Cache",
            .fields = {
                SessionDiagnosticsField {
                    .name = "State",
                    .value = "No selected-flow packet cache is resident.",
                },
            },
        });
    }

    if (const auto stream = selected_flow_stream_context_info(); stream.has_value()) {
        SessionDiagnosticsSection stream_section {
            .title = "Selected-flow Stream Context",
        };
        append_diagnostics_field(stream_section, "Flow index", static_cast<std::uint64_t>(stream->flow_index));
        append_diagnostics_field(
            stream_section,
            "Total selected-flow packet count",
            static_cast<std::uint64_t>(stream->total_flow_packet_count)
        );
        append_diagnostics_field(
            stream_section,
            "Materialized packet window count",
            static_cast<std::uint64_t>(stream->materialized_packet_window_count)
        );
        append_diagnostics_field(
            stream_section,
            "Materialized cumulative item limit",
            static_cast<std::uint64_t>(stream->materialized_cumulative_item_limit)
        );
        append_diagnostics_field(
            stream_section,
            "Materialized row count",
            static_cast<std::uint64_t>(stream->materialized_row_count)
        );
        append_diagnostics_field(
            stream_section,
            "Committed stable row count",
            static_cast<std::uint64_t>(stream->committed_stable_row_count)
        );
        append_diagnostics_field(
            stream_section,
            "Provisional row count",
            static_cast<std::uint64_t>(stream->provisional_row_count)
        );
        append_diagnostics_field(
            stream_section,
            "Has window-incomplete suffix",
            yes_no(stream->has_window_incomplete_suffix)
        );
        append_diagnostics_field(stream_section, "Has pagination lookahead", yes_no(stream->has_pagination_lookahead));
        append_diagnostics_field(stream_section, "Valid", yes_no(stream->valid));
        append_diagnostics_field(stream_section, "Generation", stream->generation);
        snapshot.sections.push_back(std::move(stream_section));
    } else {
        snapshot.sections.push_back(SessionDiagnosticsSection {
            .title = "Selected-flow Stream Context",
            .fields = {
                SessionDiagnosticsField {
                    .name = "State",
                    .value = "No selected-flow stream context is resident.",
                },
            },
        });
    }

    return snapshot;
}

std::string format_session_diagnostics_text(const SessionDiagnosticsSnapshot& snapshot) {
    std::ostringstream out {};
    bool first_section = true;
    for (const auto& section : snapshot.sections) {
        if (!first_section) {
            out << '\n';
        }
        first_section = false;

        out << section.title << '\n';
        for (const auto& field : section.fields) {
            out << field.name << ": " << field.value << '\n';
        }
    }
    return out.str();
}

CaptureState& CaptureSession::state() noexcept {
    return state_;
}

const CaptureState& CaptureSession::state() const noexcept {
    return state_;
}

}  // namespace pfl

