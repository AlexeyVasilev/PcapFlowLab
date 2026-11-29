#include <algorithm>
#include <array>
#include <fstream>
#include <filesystem>
#include <functional>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>

#include "TestSupport.h"
#include "app/frontend/FrontendSessionAdapter.h"
#include "app/session/CaptureSession.h"
#include "app/session/FlowRows.h"
#include "app/session/SessionFormatting.h"
#include "app/session/ProtocolPathPresentation.h"
#include "app/session/SessionFlowHelpers.h"
#include "app/session/SelectedFlowPacketSemantics.h"
#include "app/session/ProtocolPathTextExport.h"
#include "PcapTestUtils.h"
#include "core/domain/ProtocolPath.h"
#include "core/services/CaptureImportApplication.h"
#include "core/services/CaptureImporter.h"

namespace pfl::tests {

namespace {

constexpr auto kIdentityTreeIpContextMode = ProtocolPathStatisticsMode::identity_tree_ip_context;

std::filesystem::path fixture_path(const std::filesystem::path& relative_path) {
    return std::filesystem::path(__FILE__).parent_path().parent_path() / "data" / relative_path;
}

std::string read_text_file(const std::filesystem::path& path) {
    std::ifstream stream {path, std::ios::binary};
    PFL_REQUIRE(stream.is_open());
    return std::string(std::istreambuf_iterator<char> {stream}, std::istreambuf_iterator<char> {});
}

std::vector<std::string> split_lines(const std::string& text) {
    std::vector<std::string> lines {};
    std::string current {};
    for (const char ch : text) {
        if (ch == '\n') {
            lines.push_back(current);
            current.clear();
            continue;
        }
        if (ch != '\r') {
            current.push_back(ch);
        }
    }
    if (!current.empty()) {
        lines.push_back(current);
    }
    return lines;
}

bool has_trailing_whitespace(const std::string& line) {
    return !line.empty() && (line.back() == ' ' || line.back() == '\t');
}

std::string left_pad(const std::string_view text, const std::size_t width) {
    if (text.size() >= width) {
        return std::string {text};
    }
    return std::string(width - text.size(), ' ') + std::string {text};
}

CaptureState require_imported_capture_state(const std::filesystem::path& path) {
    CaptureImporter importer {};
    CaptureState state {};
    PFL_REQUIRE(importer.import_capture(path, state));
    return state;
}

const PacketRef* find_packet_ref(const CaptureState& state, const std::uint64_t packet_index) {
    for (const auto* connection : state.ipv4_connections.list()) {
        for (const auto& packet : connection->flow_a.packets) {
            if (packet.packet_index == packet_index) {
                return &packet;
            }
        }
        for (const auto& packet : connection->flow_b.packets) {
            if (packet.packet_index == packet_index) {
                return &packet;
            }
        }
    }

    for (const auto* connection : state.ipv6_connections.list()) {
        for (const auto& packet : connection->flow_a.packets) {
            if (packet.packet_index == packet_index) {
                return &packet;
            }
        }
        for (const auto& packet : connection->flow_b.packets) {
            if (packet.packet_index == packet_index) {
                return &packet;
            }
        }
    }

    for (const auto& record : state.unrecognized_packets) {
        if (record.packet.packet_index == packet_index) {
            return &record.packet;
        }
    }

    return nullptr;
}

std::optional<ProtocolPathId> find_packet_flow_protocol_path_id(const CaptureState& state, const std::uint64_t packet_index) {
    for (const auto* connection : state.ipv4_connections.list()) {
        for (const auto& packet : connection->flow_a.packets) {
            if (packet.packet_index == packet_index) {
                return connection->key.protocol_path_id;
            }
        }
        for (const auto& packet : connection->flow_b.packets) {
            if (packet.packet_index == packet_index) {
                return connection->key.protocol_path_id;
            }
        }
    }

    for (const auto* connection : state.ipv6_connections.list()) {
        for (const auto& packet : connection->flow_a.packets) {
            if (packet.packet_index == packet_index) {
                return connection->key.protocol_path_id;
            }
        }
        for (const auto& packet : connection->flow_b.packets) {
            if (packet.packet_index == packet_index) {
                return connection->key.protocol_path_id;
            }
        }
    }

    return std::nullopt;
}

ProtocolPathId require_packet_flow_protocol_path_id(const CaptureState& state, const std::uint64_t packet_index) {
    const auto path_id = find_packet_flow_protocol_path_id(state, packet_index);
    PFL_REQUIRE(path_id.has_value());
    PFL_REQUIRE(*path_id != kInvalidProtocolPathId);
    return *path_id;
}

std::string require_packet_protocol_path_text(const CaptureState& state, const std::uint64_t packet_index) {
    const auto path_id = require_packet_flow_protocol_path_id(state, packet_index);
    const auto* path = state.protocol_path_registry.find(path_id);
    PFL_REQUIRE(path != nullptr);
    return format_protocol_path(*path);
}

CaptureImportOptions fast_import_options() {
    CaptureImportOptions options {};
    return options;
}

CaptureImportOptions vlan_and_mpls_agnostic_import_options() {
    return CaptureImportOptions {
        .settings = AnalysisSettings {
            .ignore_vlan_and_mpls_layers_when_grouping_flows = true,
        },
    };
}

CaptureImportOptions gtpu_teid_agnostic_import_options() {
    return CaptureImportOptions {
        .settings = AnalysisSettings {
            .ignore_gtpu_teids_when_grouping_inner_flows = true,
        },
    };
}

CaptureImportOptions non_terminal_ip_agnostic_import_options() {
    return CaptureImportOptions {
        .settings = AnalysisSettings {
            .ignore_non_terminal_ip_endpoints_when_grouping_flows = true,
        },
    };
}

ProtocolPathId flow_protocol_path_id(const FlowRow& row) {
    if (std::holds_alternative<ConnectionKeyV4>(row.key)) {
        return std::get<ConnectionKeyV4>(row.key).protocol_path_id;
    }

    return std::get<ConnectionKeyV6>(row.key).protocol_path_id;
}

std::string protocol_path_text_or_invalid(const CaptureState& state, const ProtocolPathId id) {
    if (id == kInvalidProtocolPathId) {
        return "invalid";
    }

    const auto* path = state.protocol_path_registry.find(id);
    if (path == nullptr) {
        return "missing";
    }

    return format_protocol_path(*path);
}

std::string normalized_protocol_path_text_for_flow_identity(
    const CaptureState& state,
    const ProtocolPathId id,
    const AnalysisSettings& settings = {}
) {
    if (id == kInvalidProtocolPathId) {
        return "invalid";
    }

    const auto* path = state.protocol_path_registry.find(id);
    if (path == nullptr) {
        return "missing";
    }

    const auto normalized = normalize_protocol_path_for_flow_identity(path->view(), settings);
    if (!normalized.has_value()) {
        return format_protocol_path(*path);
    }

    return format_protocol_path(*normalized);
}

std::filesystem::path write_vlan_asymmetric_bidirectional_capture(
    const std::string& name,
    const std::vector<std::pair<std::uint16_t, std::uint16_t>>& forward_tags,
    const std::vector<std::pair<std::uint16_t, std::uint16_t>>& reverse_tags
) {
    return write_temp_pcap(
        name,
        make_classic_pcap({
            {100, add_vlan_tags(
                make_ethernet_ipv4_tcp_packet(
                    ipv4(10, 0, 0, 1),
                    ipv4(10, 0, 0, 2),
                    50000,
                    443),
                forward_tags)},
            {200, add_vlan_tags(
                make_ethernet_ipv4_tcp_packet(
                    ipv4(10, 0, 0, 2),
                    ipv4(10, 0, 0, 1),
                    443,
                    50000),
                reverse_tags)},
        })
    );
}

const FrontendProtocolPathPresentationDto* find_frontend_protocol_path_presentation(
    const std::vector<FrontendProtocolPathPresentationDto>& presentations,
    const ProtocolPathId protocol_path_id
) {
    const auto found = std::find_if(presentations.begin(), presentations.end(), [protocol_path_id](const auto& row) {
        return row.protocol_path_id == protocol_path_id;
    });
    return found == presentations.end() ? nullptr : &*found;
}

std::string join_packet_indices(const std::vector<PacketRef>& packets) {
    std::ostringstream builder {};
    for (std::size_t index = 0; index < packets.size(); ++index) {
        if (index != 0U) {
            builder << ',';
        }
        builder << packets[index].packet_index;
    }
    return builder.str();
}

std::string join_packet_numbers(const std::vector<PacketRef>& packets) {
    std::ostringstream builder {};
    for (std::size_t index = 0; index < packets.size(); ++index) {
        if (index != 0U) {
            builder << ',';
        }
        builder << '#' << (packets[index].packet_index + 1U);
    }
    return builder.str();
}

std::string summarize_packet_path_ids(const CaptureState& state, const std::vector<PacketRef>& packets) {
    std::map<ProtocolPathId, std::vector<std::uint64_t>> packets_by_path {};
    for (const auto& packet : packets) {
        const auto path_id = find_packet_flow_protocol_path_id(state, packet.packet_index).value_or(kInvalidProtocolPathId);
        packets_by_path[path_id].push_back(packet.packet_index);
    }

    std::ostringstream builder {};
    bool first_entry = true;
    for (const auto& [path_id, packet_indices] : packets_by_path) {
        if (!first_entry) {
            builder << "; ";
        }
        first_entry = false;

        builder << "id=" << path_id
                << " [" << protocol_path_text_or_invalid(state, path_id) << "] packets=";
        for (std::size_t index = 0; index < packet_indices.size(); ++index) {
            if (index != 0U) {
                builder << ',';
            }
            builder << packet_indices[index];
        }
    }
    return builder.str();
}

std::vector<std::string> badge_short_labels(const std::vector<ProtocolPathBadgeRow>& badges) {
    std::vector<std::string> labels {};
    labels.reserve(badges.size());
    for (const auto& badge : badges) {
        labels.push_back(badge.short_label);
    }
    return labels;
}

const ProtocolPathStatisticsRow* find_protocol_path_stats_row(
    const CaptureProtocolPathSummary& summary,
    const std::string& path_text
) {
    const auto found = std::find_if(summary.rows.begin(), summary.rows.end(), [&](const auto& row) {
        return row.path_text == path_text;
    });
    return found == summary.rows.end() ? nullptr : &(*found);
}

const ProtocolPathStatisticsRow* find_protocol_path_stats_row_by_node_id(
    const CaptureProtocolPathSummary& summary,
    const std::uint64_t node_id
) {
    const auto found = std::find_if(summary.rows.begin(), summary.rows.end(), [&](const auto& row) {
        return row.node_id == node_id;
    });
    return found == summary.rows.end() ? nullptr : &(*found);
}

const ProtocolPathStatisticsRow* find_context_stats_row(
    const CaptureProtocolPathSummary& summary,
    const std::string_view structural_path,
    const std::string_view layer_text
) {
    const auto found = std::find_if(summary.rows.begin(), summary.rows.end(), [&](const auto& row) {
        return std::string_view {row.path_text} == structural_path &&
            std::string_view {row.layer_text} == layer_text;
    });
    return found == summary.rows.end() ? nullptr : &*found;
}

void expect_protocol_path_stats_membership(
    const CaptureSession& session,
    const CaptureProtocolPathSummary& summary,
    const ProtocolPathStatisticsMode mode,
    const std::string& path_text,
    const std::vector<FlowIndex>& expected_flow_indices
) {
    const auto* row = find_protocol_path_stats_row(summary, path_text);
    PFL_REQUIRE(row != nullptr);
    const auto actual_flow_indices = session.protocol_path_summary_flow_indices(mode, row->node_id);
    PFL_EXPECT(actual_flow_indices == expected_flow_indices);
    PFL_EXPECT(actual_flow_indices.size() == row->flow_count);
}

void expect_protocol_path_stats_row(
    const CaptureProtocolPathSummary& summary,
    const std::string& path_text,
    const std::uint64_t expected_flow_count,
    const std::uint64_t expected_packet_count
) {
    const auto* row = find_protocol_path_stats_row(summary, path_text);
    PFL_REQUIRE(row != nullptr);
    PFL_EXPECT(row->flow_count == expected_flow_count);
    PFL_EXPECT(row->packet_count == expected_packet_count);
}

void expect_protocol_path_stats_layer_text(
    const CaptureProtocolPathSummary& summary,
    const std::string& path_text,
    const std::string& expected_layer_text
) {
    const auto* row = find_protocol_path_stats_row(summary, path_text);
    PFL_REQUIRE(row != nullptr);
    PFL_EXPECT(row->layer_text == expected_layer_text);
}

void expect_no_protocol_path_stats_row(
    const CaptureProtocolPathSummary& summary,
    const std::string& path_text
) {
    PFL_EXPECT(find_protocol_path_stats_row(summary, path_text) == nullptr);
}

void expect_matching_protocol_path_summary_projection(
    const CaptureProtocolPathSummary& expected,
    const CaptureProtocolPathSummary& projected
) {
    PFL_EXPECT(projected.mode == expected.mode);
    PFL_EXPECT(projected.total_flow_count == expected.total_flow_count);
    PFL_EXPECT(projected.total_packet_count == expected.total_packet_count);
    PFL_EXPECT(projected.total_original_byte_count == expected.total_original_byte_count);
    PFL_EXPECT(projected.rows.size() == expected.rows.size());

    for (std::size_t index = 0U; index < expected.rows.size(); ++index) {
        const auto& expected_row = expected.rows[index];
        const auto& projected_row = projected.rows[index];
        PFL_EXPECT(projected_row.node_id == expected_row.node_id);
        PFL_EXPECT(projected_row.parent_node_id == expected_row.parent_node_id);
        PFL_EXPECT(projected_row.depth == expected_row.depth);
        PFL_EXPECT(projected_row.layer == expected_row.layer);
        PFL_EXPECT(projected_row.path == expected_row.path);
        PFL_EXPECT(projected_row.layer_text == expected_row.layer_text);
        PFL_EXPECT(projected_row.path_text == expected_row.path_text);
        PFL_EXPECT(projected_row.compact_text == expected_row.compact_text);
        PFL_EXPECT(projected_row.has_children == expected_row.has_children);
        PFL_EXPECT(projected_row.is_terminal == expected_row.is_terminal);
        PFL_EXPECT(projected_row.flow_count == expected_row.flow_count);
        PFL_EXPECT(projected_row.packet_count == expected_row.packet_count);
        PFL_EXPECT(projected_row.original_byte_count == expected_row.original_byte_count);
        PFL_EXPECT(projected_row.flow_percent == expected_row.flow_percent);
        PFL_EXPECT(projected_row.packet_percent == expected_row.packet_percent);
        PFL_EXPECT(projected_row.original_byte_percent == expected_row.original_byte_percent);
        PFL_EXPECT(projected_row.flow_count_text == expected_row.flow_count_text);
        PFL_EXPECT(projected_row.packet_count_text == expected_row.packet_count_text);
        PFL_EXPECT(projected_row.original_byte_count_text == expected_row.original_byte_count_text);
        PFL_EXPECT(badge_short_labels(projected_row.badges) == badge_short_labels(expected_row.badges));
    }
}

std::string format_fixture_flow_diagnostics(
    const std::filesystem::path& relative_path,
    const CaptureSession& session
) {
    const auto& state = session.state();
    const auto rows = session.list_flows();

    std::ostringstream builder {};
    builder << "Protocol-path diagnostics for " << relative_path.generic_string() << '\n';
    builder << "flow_count=" << rows.size() << '\n';

    for (std::size_t flow_index = 0U; flow_index < rows.size(); ++flow_index) {
        const auto& row = rows[flow_index];
        const auto packets = session.flow_packets(flow_index);
        const auto packet_rows = session.list_flow_packets(flow_index);
        builder << "  flow[" << flow_index << "]: protocol=" << row.protocol_text
                << " tuple=" << row.endpoint_a << " <-> " << row.endpoint_b
                << " packet_count=" << row.packet_count
                << " flow_protocol_path_id=" << flow_protocol_path_id(row)
                << " flow_protocol_path=" << protocol_path_text_or_invalid(state, flow_protocol_path_id(row))
                << '\n';
        builder << "    packet_rows.count=" << packet_rows.size();
        if (!packet_rows.empty()) {
            builder << " first_row={row=" << packet_rows.front().row_number
                    << ",packet_index=" << packet_rows.front().packet_index
                    << ",payload_length=" << packet_rows.front().payload_length
                    << "} last_row={row=" << packet_rows.back().row_number
                    << ",packet_index=" << packet_rows.back().packet_index
                    << ",payload_length=" << packet_rows.back().payload_length
                    << "}";
        }
        builder << '\n';
        if (!packets.has_value()) {
            builder << "    packets: unavailable\n";
            continue;
        }

        builder << "    packet_indices=[" << join_packet_indices(*packets) << "]\n";
        builder << "    packet_numbers=[" << join_packet_numbers(*packets) << "]\n";
        builder << "    packet_paths=" << summarize_packet_path_ids(state, *packets) << '\n';
    }

    return builder.str();
}

void expect_layer_key_equality() {
    PFL_EXPECT(LayerKey::ipv4() == LayerKey::ipv4());
    PFL_EXPECT(LayerKey::ipv4() != LayerKey::ipv6());
    PFL_EXPECT(LayerKey::vlan(100U) == LayerKey::vlan(100U));
    PFL_EXPECT(LayerKey::vlan(100U) != LayerKey::vlan(200U));
    PFL_EXPECT(LayerKey::gre() == LayerKey::gre());
    PFL_EXPECT(LayerKey::gre(0x11111111U) == LayerKey::gre(0x11111111U));
    PFL_EXPECT(LayerKey::gre() != LayerKey::gre(0x11111111U));
    PFL_EXPECT(LayerKey::gre(0x11111111U) != LayerKey::gre(0x22222222U));
    PFL_EXPECT(LayerKey::ah(0x11111111U) == LayerKey::ah(0x11111111U));
    PFL_EXPECT(LayerKey::ah(0x11111111U) != LayerKey::ah(0x22222222U));
    PFL_EXPECT(LayerKey::vxlan(100U) != LayerKey::geneve(100U));
    PFL_EXPECT(LayerKey::mpls(102U) != LayerKey::vlan(102U));

    const auto ipv4_hash_1 = std::hash<LayerKey> {}(LayerKey::ipv4());
    const auto ipv4_hash_2 = std::hash<LayerKey> {}(LayerKey::ipv4());
    const auto vlan_hash_1 = std::hash<LayerKey> {}(LayerKey::vlan(100U));
    const auto vlan_hash_2 = std::hash<LayerKey> {}(LayerKey::vlan(100U));

    PFL_EXPECT(ipv4_hash_1 == ipv4_hash_2);
    PFL_EXPECT(vlan_hash_1 == vlan_hash_2);
}

void expect_protocol_path_ordered_equality() {
    const ProtocolPath direct_a {
        LayerKey::ethernet_ii(),
        LayerKey::ipv4(),
        LayerKey::tcp(),
    };
    const ProtocolPath direct_b {
        LayerKey::ethernet_ii(),
        LayerKey::ipv4(),
        LayerKey::tcp(),
    };
    const ProtocolPath udp_path {
        LayerKey::ethernet_ii(),
        LayerKey::ipv4(),
        LayerKey::udp(),
    };
    const ProtocolPath shim_path_a {
        LayerKey::ethernet_ii(),
        LayerKey::mpls(102U),
        LayerKey::vlan(200U),
        LayerKey::ipv4(),
        LayerKey::tcp(),
    };
    const ProtocolPath shim_path_b {
        LayerKey::ethernet_ii(),
        LayerKey::vlan(200U),
        LayerKey::mpls(102U),
        LayerKey::ipv4(),
        LayerKey::tcp(),
    };

    PFL_EXPECT(direct_a == direct_b);
    PFL_EXPECT(direct_a != udp_path);
    PFL_EXPECT(shim_path_a != shim_path_b);

    const auto direct_hash_1 = std::hash<ProtocolPath> {}(direct_a);
    const auto direct_hash_2 = std::hash<ProtocolPath> {}(direct_b);
    PFL_EXPECT(direct_hash_1 == direct_hash_2);
}

void expect_identifier_differences() {
    const ProtocolPath vxlan_100 {
        LayerKey::ethernet_ii(),
        LayerKey::ipv4(),
        LayerKey::udp(),
        LayerKey::vxlan(100U),
        LayerKey::ethernet_ii(),
        LayerKey::ipv4(),
        LayerKey::tcp(),
    };
    const ProtocolPath vxlan_200 {
        LayerKey::ethernet_ii(),
        LayerKey::ipv4(),
        LayerKey::udp(),
        LayerKey::vxlan(200U),
        LayerKey::ethernet_ii(),
        LayerKey::ipv4(),
        LayerKey::tcp(),
    };
    const ProtocolPath gtpu_a {
        LayerKey::ethernet_ii(),
        LayerKey::ipv4(),
        LayerKey::udp(),
        LayerKey::gtpu(0x01020384U),
        LayerKey::ipv4(),
        LayerKey::sctp(),
    };
    const ProtocolPath gtpu_b {
        LayerKey::ethernet_ii(),
        LayerKey::ipv4(),
        LayerKey::udp(),
        LayerKey::gtpu(0x01020385U),
        LayerKey::ipv4(),
        LayerKey::sctp(),
    };
    const ProtocolPath mpls_ab {
        LayerKey::ethernet_ii(),
        LayerKey::mpls(100U),
        LayerKey::mpls(200U),
        LayerKey::ipv4(),
        LayerKey::tcp(),
    };
    const ProtocolPath mpls_ba {
        LayerKey::ethernet_ii(),
        LayerKey::mpls(200U),
        LayerKey::mpls(100U),
        LayerKey::ipv4(),
        LayerKey::tcp(),
    };

    PFL_EXPECT(vxlan_100 != vxlan_200);
    PFL_EXPECT(gtpu_a != gtpu_b);
    PFL_EXPECT(mpls_ab != mpls_ba);
}

void expect_registry_interning() {
    ProtocolPathRegistry registry {};
    ProtocolPathBuilder empty_builder {};
    const ProtocolPath empty_path {};

    const ProtocolPath direct {
        LayerKey::ethernet_ii(),
        LayerKey::ipv4(),
        LayerKey::tcp(),
    };
    const ProtocolPath direct_copy {
        LayerKey::ethernet_ii(),
        LayerKey::ipv4(),
        LayerKey::tcp(),
    };
    const ProtocolPath shim {
        LayerKey::ethernet_ii(),
        LayerKey::mpls(102U),
        LayerKey::vlan(200U),
        LayerKey::ipv4(),
        LayerKey::tcp(),
    };

    PFL_EXPECT(registry.size() == 0U);
    PFL_EXPECT(registry.find(kInvalidProtocolPathId) == nullptr);
    PFL_EXPECT(registry.find(999U) == nullptr);
    PFL_EXPECT(registry.intern(empty_builder.view()) == kInvalidProtocolPathId);
    PFL_EXPECT(registry.size() == 0U);
    PFL_EXPECT(registry.intern(empty_path) == kInvalidProtocolPathId);
    PFL_EXPECT(registry.size() == 0U);
    PFL_EXPECT(registry.intern(ProtocolPath {}) == kInvalidProtocolPathId);
    PFL_EXPECT(registry.size() == 0U);

    const auto direct_id = registry.intern(direct);
    const auto direct_copy_id = registry.intern(direct_copy);
    const auto shim_id = registry.intern(shim);

    PFL_EXPECT(direct_id == 1U);
    PFL_EXPECT(direct_id != kInvalidProtocolPathId);
    PFL_EXPECT(direct_id == direct_copy_id);
    PFL_EXPECT(shim_id == 2U);
    PFL_EXPECT(shim_id != kInvalidProtocolPathId);
    PFL_EXPECT(shim_id != direct_id);
    PFL_EXPECT(registry.size() == 2U);
    PFL_EXPECT(registry.intern(ProtocolPath {}) == kInvalidProtocolPathId);
    PFL_EXPECT(registry.size() == 2U);

    const auto* stored_direct = registry.find(direct_id);
    const auto* stored_shim = registry.find(shim_id);
    PFL_REQUIRE(stored_direct != nullptr);
    PFL_REQUIRE(stored_shim != nullptr);
    PFL_EXPECT(*stored_direct == direct);
    PFL_EXPECT(*stored_shim == shim);
}

void expect_registry_view_interning() {
    ProtocolPathRegistry registry {};
    ProtocolPathBuilder empty_builder {};

    ProtocolPathBuilder direct_builder {};
    PFL_EXPECT(direct_builder.push(LayerKey::ethernet_ii()));
    PFL_EXPECT(direct_builder.push(LayerKey::ipv4()));
    PFL_EXPECT(direct_builder.push(LayerKey::tcp()));

    ProtocolPathBuilder direct_copy_builder {};
    PFL_EXPECT(direct_copy_builder.push(LayerKey::ethernet_ii()));
    PFL_EXPECT(direct_copy_builder.push(LayerKey::ipv4()));
    PFL_EXPECT(direct_copy_builder.push(LayerKey::tcp()));

    ProtocolPathBuilder shim_builder {};
    PFL_EXPECT(shim_builder.push(LayerKey::ethernet_ii()));
    PFL_EXPECT(shim_builder.push(LayerKey::mpls(102U)));
    PFL_EXPECT(shim_builder.push(LayerKey::vlan(200U)));
    PFL_EXPECT(shim_builder.push(LayerKey::ipv4()));
    PFL_EXPECT(shim_builder.push(LayerKey::tcp()));

    ProtocolPathBuilder gre_key_builder {};
    PFL_EXPECT(gre_key_builder.push(LayerKey::ethernet_ii()));
    PFL_EXPECT(gre_key_builder.push(LayerKey::ipv4()));
    PFL_EXPECT(gre_key_builder.push(LayerKey::gre(0x11111111U)));
    PFL_EXPECT(gre_key_builder.push(LayerKey::ipv4()));
    PFL_EXPECT(gre_key_builder.push(LayerKey::udp()));

    ProtocolPathBuilder gre_key_copy_builder {};
    PFL_EXPECT(gre_key_copy_builder.push(LayerKey::ethernet_ii()));
    PFL_EXPECT(gre_key_copy_builder.push(LayerKey::ipv4()));
    PFL_EXPECT(gre_key_copy_builder.push(LayerKey::gre(0x11111111U)));
    PFL_EXPECT(gre_key_copy_builder.push(LayerKey::ipv4()));
    PFL_EXPECT(gre_key_copy_builder.push(LayerKey::udp()));

    ProtocolPathBuilder esp_builder {};
    PFL_EXPECT(esp_builder.push(LayerKey::ethernet_ii()));
    PFL_EXPECT(esp_builder.push(LayerKey::ipv4()));
    PFL_EXPECT(esp_builder.push(LayerKey::esp(0x01020304U)));

    ProtocolPathBuilder ah_builder {};
    PFL_EXPECT(ah_builder.push(LayerKey::ethernet_ii()));
    PFL_EXPECT(ah_builder.push(LayerKey::ipv4()));
    PFL_EXPECT(ah_builder.push(LayerKey::ah(0x01020304U)));
    PFL_EXPECT(ah_builder.push(LayerKey::tcp()));

    ProtocolPathBuilder esp_copy_builder {};
    PFL_EXPECT(esp_copy_builder.push(LayerKey::ethernet_ii()));
    PFL_EXPECT(esp_copy_builder.push(LayerKey::ipv4()));
    PFL_EXPECT(esp_copy_builder.push(LayerKey::esp(0x01020304U)));

    ProtocolPathBuilder esp_other_builder {};
    PFL_EXPECT(esp_other_builder.push(LayerKey::ethernet_ii()));
    PFL_EXPECT(esp_other_builder.push(LayerKey::ipv4()));
    PFL_EXPECT(esp_other_builder.push(LayerKey::esp(0x11121314U)));

    PFL_EXPECT(registry.intern(empty_builder.view()) == kInvalidProtocolPathId);
    PFL_EXPECT(registry.size() == 0U);

    const auto direct_id = registry.intern(direct_builder.view());
    const auto direct_copy_id = registry.intern(direct_copy_builder.view());
    const auto shim_id = registry.intern(shim_builder.view());
    const auto gre_key_id = registry.intern(gre_key_builder.view());
    const auto gre_key_copy_id = registry.intern(gre_key_copy_builder.view());
    const auto esp_id = registry.intern(esp_builder.view());
    const auto esp_copy_id = registry.intern(esp_copy_builder.view());
    const auto esp_other_id = registry.intern(esp_other_builder.view());
    const auto ah_id = registry.intern(ah_builder.view());

    PFL_EXPECT(direct_id == 1U);
    PFL_EXPECT(direct_copy_id == direct_id);
    PFL_EXPECT(shim_id == 2U);
    PFL_EXPECT(gre_key_id == 3U);
    PFL_EXPECT(gre_key_copy_id == gre_key_id);
    PFL_EXPECT(esp_id == 4U);
    PFL_EXPECT(esp_copy_id == esp_id);
    PFL_EXPECT(esp_other_id == 5U);
    PFL_EXPECT(ah_id == 6U);
    PFL_EXPECT(registry.size() == 6U);
    PFL_EXPECT(registry.intern(empty_builder.view()) == kInvalidProtocolPathId);
    PFL_EXPECT(registry.size() == 6U);

    const auto* stored_direct = registry.find(direct_id);
    const auto* stored_shim = registry.find(shim_id);
    const auto* stored_gre_key = registry.find(gre_key_id);
    const auto* stored_esp = registry.find(esp_id);
    const auto* stored_other_esp = registry.find(esp_other_id);
    PFL_REQUIRE(stored_direct != nullptr);
    PFL_REQUIRE(stored_shim != nullptr);
    PFL_REQUIRE(stored_gre_key != nullptr);
    PFL_REQUIRE(stored_esp != nullptr);
    PFL_REQUIRE(stored_other_esp != nullptr);
    PFL_EXPECT(format_protocol_path(*stored_direct) == "EthernetII -> IPv4 -> TCP");
    PFL_EXPECT(format_protocol_path(*stored_shim) == "EthernetII -> MPLS(label=102) -> VLAN(vid=200) -> IPv4 -> TCP");
    PFL_EXPECT(format_protocol_path(*stored_gre_key) == "EthernetII -> IPv4 -> GRE(key=0x11111111) -> IPv4 -> UDP");
    PFL_EXPECT(format_protocol_path(*stored_esp) == "EthernetII -> IPv4 -> ESP(spi=0x01020304)");
    PFL_EXPECT(format_protocol_path(*stored_other_esp) == "EthernetII -> IPv4 -> ESP(spi=0x11121314)");
}

void expect_compact_ipv6_address_formatting() {
    using session_detail::format_ipv6_address_compact;
    PFL_EXPECT(format_ipv6_address_compact({0x20, 0x01, 0x0d, 0xb8, 0x02, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}) ==
        "2001:db8:210::1");
    PFL_EXPECT(format_ipv6_address_compact({}) == "::");
    PFL_EXPECT(format_ipv6_address_compact({0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 2, 0, 3, 0, 4, 0, 5, 0, 6}) ==
        "2001:db8:1:2:3:4:5:6");
    PFL_EXPECT(format_ipv6_address_compact({0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1}) ==
        "2001:db8::1:0:1");
    PFL_EXPECT(format_ipv6_address_compact({0x20, 0x01, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 2, 0, 3}) ==
        "2001::1:0:0:2:3");
    PFL_EXPECT(format_ipv6_address_compact({0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1, 0, 2, 0, 3, 0, 4, 0, 5}) ==
        "2001:db8:0:1:2:3:4:5");
}

void expect_formatting() {
    const ProtocolPath direct {
        LayerKey::ethernet_ii(),
        LayerKey::ipv4(),
        LayerKey::tcp(),
    };
    const ProtocolPath shim {
        LayerKey::ethernet_ii(),
        LayerKey::mpls(102U),
        LayerKey::vlan(200U),
        LayerKey::ipv4(),
        LayerKey::tcp(),
    };
    const ProtocolPath vxlan {
        LayerKey::ethernet_ii(),
        LayerKey::ipv4(),
        LayerKey::udp(),
        LayerKey::vxlan(100U),
        LayerKey::ethernet_ii(),
        LayerKey::ipv4(),
        LayerKey::tcp(),
    };
    const ProtocolPath gtpu {
        LayerKey::ethernet_ii(),
        LayerKey::ipv4(),
        LayerKey::udp(),
        LayerKey::gtpu(0x01020384U),
        LayerKey::ipv4(),
        LayerKey::sctp(),
    };
    const ProtocolPath gtpu_without_teid {
        LayerKey::ethernet_ii(),
        LayerKey::ipv4(),
        LayerKey::udp(),
        LayerKey::gtpu(),
        LayerKey::ipv4(),
        LayerKey::sctp(),
    };
    const ProtocolPath gre_key {
        LayerKey::ethernet_ii(),
        LayerKey::ipv4(),
        LayerKey::gre(0x11111111U),
        LayerKey::ipv4(),
        LayerKey::udp(),
    };
    const ProtocolPath llc_snap {
        LayerKey::ieee8023(),
        LayerKey::llc_snap(),
        LayerKey::ipv4(),
        LayerKey::tcp(),
    };
    const ProtocolPath mpls_pw {
        LayerKey::ethernet_ii(),
        LayerKey::mpls(24050U),
        LayerKey::mpls(16050U),
        LayerKey::mpls_pw(),
        LayerKey::ethernet_ii(),
        LayerKey::ipv4(),
        LayerKey::tcp(),
    };
    const ProtocolPath pbb {
        LayerKey::ethernet_ii(),
        LayerKey::pbb(0x123456U),
        LayerKey::ethernet_ii(),
        LayerKey::ipv4(),
        LayerKey::tcp(),
    };
    const ProtocolPath pppoe {
        LayerKey::ethernet_ii(),
        LayerKey::pppoe(),
        LayerKey::ppp(),
        LayerKey::ipv4(),
        LayerKey::tcp(),
    };
    const ProtocolPath macsec {
        LayerKey::ethernet_ii(),
        LayerKey::macsec(),
    };
    const ProtocolPath esp {
        LayerKey::ethernet_ii(),
        LayerKey::ipv4(),
        LayerKey::esp(0x01020304U),
    };
    const ProtocolPath ah {
        LayerKey::ethernet_ii(),
        LayerKey::ipv4(),
        LayerKey::ah(0x01020304U),
        LayerKey::tcp(),
    };

    PFL_EXPECT(format_protocol_layer_key(LayerKey::ethernet_ii()) == "EthernetII");
    PFL_EXPECT(format_protocol_layer_key(LayerKey::ieee8023()) == "IEEE 802.3");
    PFL_EXPECT(format_protocol_layer_key(LayerKey::llc_snap()) == "LLC/SNAP");
    PFL_EXPECT(format_protocol_layer_key(LayerKey::ipv4()) == "IPv4");
    PFL_EXPECT(format_protocol_layer_key(LayerKey::tcp()) == "TCP");
    PFL_EXPECT(format_protocol_layer_key(LayerKey::vlan(200U)) == "VLAN(vid=200)");
    PFL_EXPECT(format_protocol_layer_key(LayerKey::mpls(102U)) == "MPLS(label=102)");
    PFL_EXPECT(format_protocol_layer_key(LayerKey::mpls_pw()) == "MPLS PW");
    PFL_EXPECT(format_protocol_layer_key(LayerKey::pbb(0x123456U)) == "PBB(isid=0x123456)");
    PFL_EXPECT(format_protocol_layer_key(LayerKey::pppoe()) == "PPPoE");
    PFL_EXPECT(format_protocol_layer_key(LayerKey::ppp()) == "PPP");
    PFL_EXPECT(format_protocol_layer_key(LayerKey::macsec()) == "MACsec");
    PFL_EXPECT(format_protocol_layer_key(LayerKey::vxlan(100U)) == "VXLAN(vni=100)");
    PFL_EXPECT(format_protocol_layer_key(LayerKey::geneve(200U)) == "Geneve(vni=200)");
    PFL_EXPECT(format_protocol_layer_key(LayerKey::gtpu()) == "GTP-U");
    PFL_EXPECT(format_protocol_layer_key(LayerKey::gtpu(0x01020384U)) == "GTP-U(teid=0x01020384)");
    PFL_EXPECT(format_protocol_layer_key(LayerKey::gre(0x11111111U)) == "GRE(key=0x11111111)");
    PFL_EXPECT(format_protocol_layer_key(LayerKey::esp(0x01020304U)) == "ESP(spi=0x01020304)");

    PFL_EXPECT(format_protocol_path(direct) == "EthernetII -> IPv4 -> TCP");
    PFL_EXPECT(format_protocol_path(shim) == "EthernetII -> MPLS(label=102) -> VLAN(vid=200) -> IPv4 -> TCP");
    PFL_EXPECT(format_protocol_path(vxlan) == "EthernetII -> IPv4 -> UDP -> VXLAN(vni=100) -> EthernetII -> IPv4 -> TCP");
    PFL_EXPECT(format_protocol_path(gtpu) == "EthernetII -> IPv4 -> UDP -> GTP-U(teid=0x01020384) -> IPv4 -> SCTP");
    PFL_EXPECT(format_protocol_path(gre_key) == "EthernetII -> IPv4 -> GRE(key=0x11111111) -> IPv4 -> UDP");
    PFL_EXPECT(format_protocol_path(llc_snap) == "IEEE 802.3 -> LLC/SNAP -> IPv4 -> TCP");
    PFL_EXPECT(format_protocol_path(mpls_pw)
        == "EthernetII -> MPLS(label=24050) -> MPLS(label=16050) -> MPLS PW -> EthernetII -> IPv4 -> TCP");
    PFL_EXPECT(format_protocol_path(pbb) == "EthernetII -> PBB(isid=0x123456) -> EthernetII -> IPv4 -> TCP");
    PFL_EXPECT(format_protocol_path(pppoe) == "EthernetII -> PPPoE -> PPP -> IPv4 -> TCP");
    PFL_EXPECT(format_protocol_path(macsec) == "EthernetII -> MACsec");
    PFL_EXPECT(format_protocol_path(esp) == "EthernetII -> IPv4 -> ESP(spi=0x01020304)");
}

void expect_protocol_path_presentation_mapping() {
    const ProtocolPath direct {
        LayerKey::ethernet_ii(),
        LayerKey::ipv4(),
        LayerKey::tcp(),
    };
    const ProtocolPath vxlan {
        LayerKey::ethernet_ii(),
        LayerKey::ipv4(),
        LayerKey::udp(),
        LayerKey::vxlan(100U),
        LayerKey::ethernet_ii(),
        LayerKey::ipv4(),
        LayerKey::tcp(),
    };
    const ProtocolPath gtpu {
        LayerKey::ethernet_ii(),
        LayerKey::ipv4(),
        LayerKey::udp(),
        LayerKey::gtpu(0x01020384U),
        LayerKey::ipv4(),
        LayerKey::sctp(),
    };
    const ProtocolPath gtpu_without_teid {
        LayerKey::ethernet_ii(),
        LayerKey::ipv4(),
        LayerKey::udp(),
        LayerKey::gtpu(),
        LayerKey::ipv4(),
        LayerKey::sctp(),
    };
    const ProtocolPath gre_key {
        LayerKey::ethernet_ii(),
        LayerKey::ipv4(),
        LayerKey::gre(0x11111111U),
        LayerKey::ipv4(),
        LayerKey::udp(),
    };
    const ProtocolPath mpls {
        LayerKey::ethernet_ii(),
        LayerKey::mpls(100U),
        LayerKey::mpls(200U),
        LayerKey::ipv4(),
        LayerKey::tcp(),
    };
    const ProtocolPath llc_snap {
        LayerKey::ieee8023(),
        LayerKey::llc_snap(),
        LayerKey::ipv4(),
        LayerKey::tcp(),
    };
    const ProtocolPath pbb {
        LayerKey::ethernet_ii(),
        LayerKey::pbb(0x123456U),
        LayerKey::ieee8023(),
        LayerKey::llc_snap(),
        LayerKey::ipv4(),
        LayerKey::udp(),
    };
    const ProtocolPath pppoe {
        LayerKey::ethernet_ii(),
        LayerKey::pppoe(),
        LayerKey::ppp(),
        LayerKey::ipv4(),
        LayerKey::tcp(),
    };
    const ProtocolPath macsec {
        LayerKey::ethernet_ii(),
        LayerKey::macsec(),
    };
    const ProtocolPath esp {
        LayerKey::ethernet_ii(),
        LayerKey::ipv4(),
        LayerKey::esp(0x01020304U),
    };
    const ProtocolPath ah {
        LayerKey::ethernet_ii(),
        LayerKey::ipv4(),
        LayerKey::ah(0x01020304U),
        LayerKey::tcp(),
    };

    const auto direct_presentation = session_detail::build_protocol_path_presentation(&direct);
    PFL_EXPECT(direct_presentation.full_text == "EthernetII -> IPv4 -> TCP");
    PFL_EXPECT(direct_presentation.compact_text == "EII|Ip4|TCP");
    PFL_EXPECT(badge_short_labels(direct_presentation.badges) == std::vector<std::string>({"EII", "Ip4", "TCP"}));
    PFL_EXPECT(direct_presentation.badges[0].full_name == "Ethernet II");
    PFL_EXPECT(direct_presentation.badges[0].color_key == "link");

    const auto vxlan_presentation = session_detail::build_protocol_path_presentation(&vxlan);
    PFL_EXPECT(vxlan_presentation.compact_text == "EII|Ip4|UDP|Vx|EII|Ip4|TCP");
    PFL_EXPECT(vxlan_presentation.badges[3].tooltip == "VXLAN\nVNI: 100");
    PFL_EXPECT(vxlan_presentation.badges[3].color_key == "overlay");

    const auto gtpu_presentation = session_detail::build_protocol_path_presentation(&gtpu);
    PFL_EXPECT(gtpu_presentation.badges[3].short_label == "GTP-U");
    PFL_EXPECT(gtpu_presentation.badges[3].tooltip == "GTP-U\nTEID: 0x01020384");
    PFL_EXPECT(gtpu_presentation.badges.back().short_label == "SCTP");

    const auto gtpu_without_teid_presentation = session_detail::build_protocol_path_presentation(&gtpu_without_teid);
    PFL_EXPECT(gtpu_without_teid_presentation.badges[3].short_label == "GTP-U");
    PFL_EXPECT(gtpu_without_teid_presentation.badges[3].tooltip == "GTP-U");

    const auto gre_key_presentation = session_detail::build_protocol_path_presentation(&gre_key);
    PFL_EXPECT(gre_key_presentation.compact_text == "EII|Ip4|GRE|Ip4|UDP");
    PFL_EXPECT(gre_key_presentation.badges[2].tooltip == "GRE\nKey: 0x11111111");

    const auto mpls_presentation = session_detail::build_protocol_path_presentation(&mpls);
    PFL_EXPECT(badge_short_labels(mpls_presentation.badges) == std::vector<std::string>({"EII", "M", "M", "Ip4", "TCP"}));
    PFL_EXPECT(mpls_presentation.badges[1].tooltip == "MPLS\nLabel: 100");
    PFL_EXPECT(mpls_presentation.badges[2].tooltip == "MPLS\nLabel: 200");

    const auto llc_presentation = session_detail::build_protocol_path_presentation(&llc_snap);
    PFL_EXPECT(llc_presentation.compact_text == "802.3|LLC|Ip4|TCP");
    PFL_EXPECT(llc_presentation.badges[1].full_name == "LLC/SNAP");
    PFL_EXPECT(llc_presentation.badges[1].color_key == "shim");

    const auto pbb_presentation = session_detail::build_protocol_path_presentation(&pbb);
    PFL_EXPECT(pbb_presentation.badges[1].short_label == "PBB");
    PFL_EXPECT(pbb_presentation.badges[1].tooltip == "PBB\nI-SID: 0x123456");
    PFL_EXPECT(pbb_presentation.badges[2].short_label == "802.3");
    PFL_EXPECT(pbb_presentation.badges[3].short_label == "LLC");

    const auto pppoe_presentation = session_detail::build_protocol_path_presentation(&pppoe);
    PFL_EXPECT(pppoe_presentation.compact_text == "EII|PPPoE|PPP|Ip4|TCP");
    PFL_EXPECT(pppoe_presentation.badges[1].full_name == "PPPoE");
    PFL_EXPECT(pppoe_presentation.badges[2].full_name == "PPP");

    const auto macsec_presentation = session_detail::build_protocol_path_presentation(&macsec);
    PFL_EXPECT(macsec_presentation.compact_text == "EII|MS");
    PFL_EXPECT(macsec_presentation.badges[1].full_name == "MACsec");
    PFL_EXPECT(macsec_presentation.badges[1].color_key == "security");

    const auto esp_presentation = session_detail::build_protocol_path_presentation(&esp);
    PFL_EXPECT(esp_presentation.compact_text == "EII|Ip4|ESP");
    PFL_EXPECT(esp_presentation.badges[2].short_label == "ESP");
    PFL_EXPECT(esp_presentation.badges[2].tooltip == "ESP\nSPI: 0x01020304");
    PFL_EXPECT(esp_presentation.badges[2].color_key == "security");

    const auto ah_presentation = session_detail::build_protocol_path_presentation(&ah);
    PFL_EXPECT(ah_presentation.compact_text == "EII|Ip4|AH|TCP");
    PFL_EXPECT(ah_presentation.badges[2].short_label == "AH");
    PFL_EXPECT(ah_presentation.badges[2].tooltip == "AH\nSPI: 0x01020304");
    PFL_EXPECT(ah_presentation.badges[2].color_key == "security");

    const auto unknown_presentation = session_detail::build_protocol_path_presentation(nullptr);
    PFL_EXPECT(unknown_presentation.full_text == "Unknown protocol path");
    PFL_EXPECT(unknown_presentation.compact_text == "?");
    PFL_REQUIRE(unknown_presentation.badges.size() == 1U);
    PFL_EXPECT(unknown_presentation.badges[0].short_label == "?");

    const auto legend = session_detail::protocol_path_legend_entries();
    PFL_EXPECT(legend.size() == 24U);
    PFL_EXPECT(legend.front().short_label == "EII");
    PFL_REQUIRE(legend.size() >= 6U);
    PFL_EXPECT(legend[1].short_label == "802.3");
    PFL_EXPECT(legend[2].short_label == "SLL");
    PFL_EXPECT(legend[3].short_label == "SLL2");
    PFL_EXPECT(legend[4].short_label == "LLC");
    PFL_EXPECT(legend[5].short_label == "Vl");
    PFL_EXPECT(legend.back().short_label == "?");
    PFL_EXPECT(legend.back().full_name == "Unknown");
    PFL_EXPECT(std::any_of(legend.begin(), legend.end(), [](const auto& entry) { return entry.short_label == "LLC"; }));
    PFL_EXPECT(std::any_of(legend.begin(), legend.end(), [](const auto& entry) { return entry.short_label == "PW"; }));
    PFL_EXPECT(std::any_of(legend.begin(), legend.end(), [](const auto& entry) { return entry.short_label == "PBB"; }));
    PFL_EXPECT(std::any_of(legend.begin(), legend.end(), [](const auto& entry) { return entry.short_label == "PPPoE"; }));
    PFL_EXPECT(std::any_of(legend.begin(), legend.end(), [](const auto& entry) { return entry.short_label == "PPP"; }));
    PFL_EXPECT(std::any_of(legend.begin(), legend.end(), [](const auto& entry) { return entry.short_label == "MS"; }));
    PFL_EXPECT(std::any_of(legend.begin(), legend.end(), [](const auto& entry) { return entry.short_label == "AH"; }));
    PFL_EXPECT(std::any_of(legend.begin(), legend.end(), [](const auto& entry) { return entry.short_label == "ESP"; }));
    PFL_EXPECT(!std::any_of(legend.begin(), legend.end(), [](const auto& entry) { return entry.short_label == "ARP"; }));
    PFL_EXPECT(!std::any_of(legend.begin(), legend.end(), [](const auto& entry) { return entry.short_label == "ICMP"; }));
    PFL_EXPECT(!std::any_of(legend.begin(), legend.end(), [](const auto& entry) { return entry.short_label == "ICMP6"; }));

    PFL_EXPECT(session_detail::format_protocol_path_layer_display_text(LayerKey::ethernet_ii()) == "Ethernet II");
    PFL_EXPECT(session_detail::format_protocol_path_layer_display_text(LayerKey::ieee8023()) == "IEEE 802.3");
    PFL_EXPECT(session_detail::format_protocol_path_layer_display_text(LayerKey::llc_snap()) == "LLC/SNAP");
    PFL_EXPECT(session_detail::format_protocol_path_layer_display_text(LayerKey::ipv4()) == "IPv4");
    PFL_EXPECT(session_detail::format_protocol_path_layer_display_text(LayerKey::vlan(200U)) == "VLAN (VID 200)");
    PFL_EXPECT(session_detail::format_protocol_path_layer_display_text(LayerKey::mpls(102U)) == "MPLS (label 102)");
    PFL_EXPECT(session_detail::format_protocol_path_layer_display_text(LayerKey::mpls_pw()) == "MPLS PW");
    PFL_EXPECT(session_detail::format_protocol_path_layer_display_text(LayerKey::pbb(0x123456U)) == "PBB (I-SID 0x123456)");
    PFL_EXPECT(session_detail::format_protocol_path_layer_display_text(LayerKey::pppoe()) == "PPPoE");
    PFL_EXPECT(session_detail::format_protocol_path_layer_display_text(LayerKey::ppp()) == "PPP");
    PFL_EXPECT(session_detail::format_protocol_path_layer_display_text(LayerKey::macsec()) == "MACsec");
    PFL_EXPECT(session_detail::format_protocol_path_layer_display_text(LayerKey::vxlan(100U)) == "VXLAN (VNI 100)");
    PFL_EXPECT(session_detail::format_protocol_path_layer_display_text(LayerKey::geneve(100U)) == "Geneve (VNI 100)");
    PFL_EXPECT(session_detail::format_protocol_path_layer_display_text(LayerKey::gtpu(0x01020384U)) == "GTP-U (TEID 0x01020384)");
    PFL_EXPECT(session_detail::format_protocol_path_layer_display_text(LayerKey::gre(0x11111111U)) == "GRE (key 0x11111111)");
    PFL_EXPECT(session_detail::format_protocol_path_layer_display_text(LayerKey::ah(0x01020304U)) == "AH (SPI 0x01020304)");
    PFL_EXPECT(session_detail::format_protocol_path_layer_display_text(LayerKey::esp(0x01020304U)) == "ESP (SPI 0x01020304)");
}

void expect_flow_rows_expose_protocol_path_presentation() {
    {
        CaptureSession session {};
        PFL_REQUIRE(session.open_capture(fixture_path("parsing/vxlan/01_vxlan_inner_ipv4_tcp.pcap")));
        const auto rows = session.list_flows();
        PFL_REQUIRE(rows.size() == 1U);
        PFL_REQUIRE(rows[0].protocol_path_id != kInvalidProtocolPathId);
        const auto presentation = session_detail::build_protocol_path_presentation(
            session.state().protocol_path_registry,
            rows[0].protocol_path_id
        );
        PFL_EXPECT(presentation.full_text == "EthernetII -> IPv4 -> UDP -> VXLAN(vni=100) -> EthernetII -> IPv4 -> TCP");
        PFL_EXPECT(presentation.compact_text == "EII|Ip4|UDP|Vx|EII|Ip4|TCP");
        PFL_REQUIRE(presentation.badges.size() == 7U);
        PFL_EXPECT(presentation.badges[3].tooltip == "VXLAN\nVNI: 100");
    }

    {
        CaptureSession session {};
        PFL_REQUIRE(session.open_capture(fixture_path("parsing/gtpu/01_gtpu_inner_ipv4_tcp.pcap")));
        const auto rows = session.list_flows();
        PFL_REQUIRE(rows.size() == 1U);
        PFL_REQUIRE(rows[0].protocol_path_id != kInvalidProtocolPathId);
        const auto presentation = session_detail::build_protocol_path_presentation(
            session.state().protocol_path_registry,
            rows[0].protocol_path_id
        );
        PFL_EXPECT(presentation.full_text == "EthernetII -> IPv4 -> UDP -> GTP-U(teid=0x01020304) -> IPv4 -> TCP");
        PFL_EXPECT(presentation.compact_text == "EII|Ip4|UDP|GTP-U|Ip4|TCP");
        PFL_REQUIRE(presentation.badges.size() == 6U);
        PFL_EXPECT(presentation.badges[3].tooltip == "GTP-U\nTEID: 0x01020304");
    }
}

void expect_frontend_flows_expose_protocol_path_presentation() {
    FrontendSessionAdapter adapter {};
    PFL_REQUIRE(adapter.open_capture(fixture_path("parsing/vxlan/01_vxlan_inner_ipv4_tcp.pcap")).opened);

    const auto flows = adapter.get_flows();
    const auto overview = adapter.get_overview();
    PFL_REQUIRE(flows.size() == 1U);
    PFL_REQUIRE(flows[0].protocol_path_id != kInvalidProtocolPathId);
    const auto* presentation = find_frontend_protocol_path_presentation(
        overview.protocol_path_presentations,
        flows[0].protocol_path_id
    );
    PFL_REQUIRE(presentation != nullptr);
    PFL_EXPECT(presentation->path_text == "EthernetII -> IPv4 -> UDP -> VXLAN(vni=100) -> EthernetII -> IPv4 -> TCP");
    PFL_EXPECT(presentation->compact_text == "EII|Ip4|UDP|Vx|EII|Ip4|TCP");
    PFL_REQUIRE(presentation->badges.size() == 7U);
    PFL_EXPECT(presentation->badges[3].short_label == "Vx");
    PFL_EXPECT(presentation->badges[3].tooltip == "VXLAN\nVNI: 100");
}

void expect_frontend_protocol_path_legend_exposure() {
    FrontendSessionAdapter adapter {};
    const auto legend = adapter.get_protocol_path_legend();

    PFL_REQUIRE(legend.size() == 24U);
    PFL_EXPECT(legend.front().short_label == "EII");
    PFL_REQUIRE(legend.size() >= 6U);
    PFL_EXPECT(legend[1].short_label == "802.3");
    PFL_EXPECT(legend[2].short_label == "SLL");
    PFL_EXPECT(legend[3].short_label == "SLL2");
    PFL_EXPECT(legend[4].short_label == "LLC");
    PFL_EXPECT(legend[5].short_label == "Vl");
    PFL_EXPECT(legend.back().short_label == "?");
    PFL_EXPECT(legend.back().full_name == "Unknown");

    const auto contains_short_label = [&](const std::string& short_label) {
        return std::any_of(legend.begin(), legend.end(), [&](const auto& entry) {
            return entry.short_label == short_label;
        });
    };

    PFL_EXPECT(contains_short_label("EII"));
    PFL_EXPECT(contains_short_label("LLC"));
    PFL_EXPECT(contains_short_label("Vl"));
    PFL_EXPECT(contains_short_label("M"));
    PFL_EXPECT(contains_short_label("PW"));
    PFL_EXPECT(contains_short_label("PBB"));
    PFL_EXPECT(contains_short_label("PPPoE"));
    PFL_EXPECT(contains_short_label("PPP"));
    PFL_EXPECT(contains_short_label("MS"));
    PFL_EXPECT(contains_short_label("AH"));
    PFL_EXPECT(contains_short_label("ESP"));
    PFL_EXPECT(contains_short_label("Ip4"));
    PFL_EXPECT(contains_short_label("UDP"));
    PFL_EXPECT(contains_short_label("Vx"));
    PFL_EXPECT(contains_short_label("GTP-U"));
    PFL_EXPECT(contains_short_label("?"));
    PFL_EXPECT(!contains_short_label("ARP"));
    PFL_EXPECT(!contains_short_label("ICMP"));
    PFL_EXPECT(!contains_short_label("ICMP6"));
}

void expect_protocol_path_tree_text_formatter_core_contract() {
    const CaptureProtocolPathSummary summary {
        .mode = ProtocolPathStatisticsMode::kind_overview,
        .rows = {
            ProtocolPathStatisticsRow {
                .depth = 0U,
                .layer_text = "Ethernet II",
                .path_text = "EthernetII",
                .flow_count_text = "7 (70%)",
                .packet_count_text = "11 (55%)",
                .original_byte_count_text = "2 KB (40%)",
            },
            ProtocolPathStatisticsRow {
                .depth = 2U,
                .layer_text = "UDP",
                .path_text = "EthernetII -> IPv4 -> UDP",
                .flow_count_text = "5 (50%)",
                .packet_count_text = "10 (50%)",
                .original_byte_count_text = "1 KB (20%)",
            },
        },
    };

    const auto text = session_detail::format_protocol_path_tree_text(summary);
    PFL_EXPECT(!text.empty());
    PFL_EXPECT(text.back() == '\n');
    PFL_EXPECT(text.find('\t') == std::string::npos);
    PFL_EXPECT(text.find("\xE2\x96\xB6") == std::string::npos);
    PFL_EXPECT(text.find("\xE2\x96\xBC") == std::string::npos);

    const auto lines = split_lines(text);
    PFL_REQUIRE(lines.size() == 6U);
    PFL_EXPECT(lines[0] == "Protocol Path Tree");
    PFL_EXPECT(lines[1] == "Mode: Kind overview");
    PFL_EXPECT(lines[2].empty());

    const auto flow_column = lines[3].find("Flows");
    const auto packet_column = lines[3].find("Packets");
    const auto original_bytes_column = lines[3].find("Original Bytes");
    PFL_REQUIRE(flow_column != std::string::npos);
    PFL_REQUIRE(packet_column != std::string::npos);
    PFL_REQUIRE(original_bytes_column != std::string::npos);
    const auto layer_width = std::max(
        std::max(std::string_view {"Layer"}.size(), summary.rows[0].layer_text.size()),
        (summary.rows[1].depth * 2U) + summary.rows[1].layer_text.size()
    );
    const auto flow_width = std::max(
        std::max(std::string_view {"Flows"}.size(), summary.rows[0].flow_count_text.size()),
        summary.rows[1].flow_count_text.size()
    );
    const auto packet_width = std::max(
        std::max(std::string_view {"Packets"}.size(), summary.rows[0].packet_count_text.size()),
        summary.rows[1].packet_count_text.size()
    );
    PFL_REQUIRE(original_bytes_column >= packet_width + 2U);
    const auto flow_value_column = layer_width + 2U;
    const auto packet_value_column = original_bytes_column - packet_width - 2U;
    PFL_REQUIRE(flow_value_column >= 2U);
    const auto original_bytes_width = lines[3].size() - original_bytes_column;

    PFL_EXPECT(lines[3].substr(0U, layer_width) == std::string("Layer") + std::string(layer_width - 5U, ' '));
    PFL_EXPECT(lines[3].substr(flow_value_column, flow_width) == left_pad("Flows", flow_width));
    PFL_EXPECT(lines[3].substr(packet_value_column, packet_width) == left_pad("Packets", packet_width));
    PFL_EXPECT(flow_column < packet_column);
    PFL_EXPECT(packet_column < original_bytes_column);

    const auto ethernet_layer_column = lines[4].find("Ethernet II");
    const auto ethernet_flow_column = lines[4].find("7 (70%)");
    const auto ethernet_packet_column = lines[4].find("11 (55%)");
    const auto ethernet_bytes_column = lines[4].find("2 KB (40%)");
    PFL_REQUIRE(ethernet_layer_column != std::string::npos);
    PFL_REQUIRE(ethernet_flow_column != std::string::npos);
    PFL_REQUIRE(ethernet_packet_column != std::string::npos);
    PFL_REQUIRE(ethernet_bytes_column != std::string::npos);
    PFL_EXPECT(ethernet_layer_column < ethernet_flow_column);
    PFL_EXPECT(ethernet_flow_column < ethernet_packet_column);
    PFL_EXPECT(ethernet_packet_column < ethernet_bytes_column);
    PFL_EXPECT(lines[4].substr(0U, layer_width) == std::string("Ethernet II") + std::string(layer_width - 11U, ' '));
    PFL_EXPECT(lines[4].substr(flow_value_column, flow_width) == left_pad("7 (70%)", flow_width));
    PFL_EXPECT(lines[4].substr(packet_value_column, packet_width) == left_pad("11 (55%)", packet_width));
    PFL_EXPECT(lines[4].substr(original_bytes_column, original_bytes_width)
        == left_pad("2 KB (40%)", original_bytes_width));
    PFL_EXPECT(lines[4].size() == lines[3].size());

    const auto udp_layer_column = lines[5].find("    UDP");
    const auto udp_flow_column = lines[5].find("5 (50%)");
    const auto udp_packet_column = lines[5].find("10 (50%)");
    const auto udp_bytes_column = lines[5].find("1 KB (20%)");
    PFL_REQUIRE(udp_layer_column != std::string::npos);
    PFL_REQUIRE(udp_flow_column != std::string::npos);
    PFL_REQUIRE(udp_packet_column != std::string::npos);
    PFL_REQUIRE(udp_bytes_column != std::string::npos);
    PFL_EXPECT(udp_layer_column < udp_flow_column);
    PFL_EXPECT(udp_flow_column < udp_packet_column);
    PFL_EXPECT(udp_packet_column < udp_bytes_column);
    PFL_EXPECT(lines[5].substr(0U, layer_width) == std::string("    UDP") + std::string(layer_width - 7U, ' '));
    PFL_EXPECT(lines[5].substr(flow_value_column, flow_width) == left_pad("5 (50%)", flow_width));
    PFL_EXPECT(lines[5].substr(packet_value_column, packet_width) == left_pad("10 (50%)", packet_width));
    PFL_EXPECT(lines[5].substr(original_bytes_column, original_bytes_width)
        == left_pad("1 KB (20%)", original_bytes_width));
    PFL_EXPECT(lines[5].size() == lines[3].size());

    for (const auto& line : lines) {
        PFL_EXPECT(!has_trailing_whitespace(line));
    }
}

void expect_protocol_path_tree_text_formatter_empty_state() {
    const CaptureProtocolPathSummary summary {
        .mode = ProtocolPathStatisticsMode::kind_overview,
    };

    const auto text = session_detail::format_protocol_path_tree_text(summary);
    PFL_EXPECT(text == "Protocol Path Tree\nMode: Kind overview\n\nLayer  Flows  Packets  Original Bytes\n");
}

void expect_protocol_path_tree_text_formatter_preserves_identity_labels() {
    const CaptureProtocolPathSummary summary {
        .mode = ProtocolPathStatisticsMode::identity_tree,
        .rows = {
            ProtocolPathStatisticsRow {
                .depth = 3U,
                .layer_text = "VXLAN (VNI 100)",
                .path_text = "EthernetII -> IPv4 -> UDP -> VXLAN(vni=100)",
                .flow_count_text = "1 (50%)",
                .packet_count_text = "2 (50%)",
                .original_byte_count_text = "128 B (50%)",
            },
        },
    };

    const auto text = session_detail::format_protocol_path_tree_text(summary);
    PFL_EXPECT(text.find("Mode: Identity tree") != std::string::npos);
    PFL_EXPECT(text.find("      VXLAN (VNI 100)") != std::string::npos);
    PFL_EXPECT(text.find("VXLAN(vni=100)") == std::string::npos);
}

void expect_protocol_path_tree_text_formatter_terminal_paths_use_flat_rows() {
    CaptureSession session {};
    PFL_REQUIRE(session.open_capture(fixture_path("parsing/vxlan/10_vxlan_same_inner_tuple_different_vni.pcap")));
    const auto summary = session.protocol_path_summary(ProtocolPathStatisticsMode::terminal_paths);
    const auto text = session_detail::format_protocol_path_tree_text(summary);
    const auto lines = split_lines(text);
    PFL_REQUIRE(lines.size() >= 5U);

    const auto first_data_line = lines[4];
    PFL_EXPECT(!first_data_line.empty());
    PFL_EXPECT(first_data_line.front() != ' ');
    PFL_EXPECT(first_data_line.find("EthernetII -> IPv4 -> UDP -> VXLAN(vni=100) -> EthernetII -> IPv4 -> TCP") != std::string::npos);
    PFL_EXPECT(text.find("Mode: Terminal paths") != std::string::npos);
}

void expect_protocol_path_tree_text_file_overwrite_policies() {
    const CaptureProtocolPathSummary summary {
        .mode = ProtocolPathStatisticsMode::kind_overview,
        .rows = {
            ProtocolPathStatisticsRow {
                .depth = 0U,
                .layer_text = "Ethernet II",
                .path_text = "EthernetII",
                .flow_count_text = "1 (100%)",
                .packet_count_text = "1 (100%)",
                .original_byte_count_text = "64 B (100%)",
            },
        },
    };

    const auto output_path = std::filesystem::temp_directory_path() / "pfl_protocol_path_tree_export.txt";
    std::filesystem::remove(output_path);

    std::string error_text {};
    PFL_EXPECT(session_detail::export_protocol_path_tree_text(
        summary,
        output_path,
        session_detail::TextExportOverwritePolicy::fail_if_exists,
        &error_text));
    PFL_EXPECT(read_text_file(output_path) == session_detail::format_protocol_path_tree_text(summary));

    const auto original_text = read_text_file(output_path);
    error_text.clear();
    PFL_EXPECT(!session_detail::export_protocol_path_tree_text(
        summary,
        output_path,
        session_detail::TextExportOverwritePolicy::fail_if_exists,
        &error_text));
    PFL_EXPECT(error_text == "Output file already exists.");
    PFL_EXPECT(read_text_file(output_path) == original_text);

    const CaptureProtocolPathSummary replacement_summary {
        .mode = ProtocolPathStatisticsMode::identity_tree,
        .rows = {
            ProtocolPathStatisticsRow {
                .depth = 0U,
                .layer_text = "VXLAN (VNI 200)",
                .path_text = "EthernetII -> IPv4 -> UDP -> VXLAN(vni=200)",
                .flow_count_text = "2 (100%)",
                .packet_count_text = "2 (100%)",
                .original_byte_count_text = "256 B (100%)",
            },
        },
    };
    error_text.clear();
    PFL_EXPECT(session_detail::export_protocol_path_tree_text(
        replacement_summary,
        output_path,
        session_detail::TextExportOverwritePolicy::overwrite_existing,
        &error_text));
    PFL_EXPECT(read_text_file(output_path) == session_detail::format_protocol_path_tree_text(replacement_summary));
}

void expect_frontend_protocol_path_tree_export_matches_shared_formatter() {
    const auto capture_path = fixture_path("parsing/vxlan/10_vxlan_same_inner_tuple_different_vni.pcap");
    FrontendSessionAdapter adapter {};
    PFL_REQUIRE(adapter.open_capture(capture_path).opened);

    CaptureSession session {};
    PFL_REQUIRE(session.open_capture(capture_path));
    const auto summary = session.protocol_path_summary(ProtocolPathStatisticsMode::identity_tree);
    const auto expected_text = session_detail::format_protocol_path_tree_text(summary);

    const auto output_path = std::filesystem::temp_directory_path() / "pfl_protocol_path_tree_adapter.txt";
    std::filesystem::remove(output_path);
    const auto result = adapter.export_protocol_path_tree(ProtocolPathStatisticsMode::identity_tree, output_path);
    PFL_EXPECT(result.exported);
    PFL_EXPECT(result.error_text.empty());
    PFL_EXPECT(read_text_file(output_path) == expected_text);
}

void expect_builder_empty_state() {
    ProtocolPathBuilder builder {};

    PFL_EXPECT(builder.empty());
    PFL_EXPECT(builder.size() == 0U);
    PFL_EXPECT(!builder.full());
    PFL_EXPECT(!builder.overflowed());

    const auto path = builder.to_path();
    PFL_EXPECT(path.empty());
}

void expect_builder_push_order() {
    ProtocolPathBuilder builder {};

    PFL_EXPECT(builder.push(LayerKey::ethernet_ii()));
    PFL_EXPECT(builder.push(LayerKey::ipv4()));
    PFL_EXPECT(builder.push(LayerKey::tcp()));
    PFL_EXPECT(builder.size() == 3U);
    PFL_EXPECT(!builder.empty());
    PFL_EXPECT(builder[0] == LayerKey::ethernet_ii());
    PFL_EXPECT(builder[1] == LayerKey::ipv4());
    PFL_EXPECT(builder[2] == LayerKey::tcp());

    const auto path = builder.to_path();
    PFL_EXPECT(path.size() == 3U);
    PFL_EXPECT(format_protocol_path(path) == "EthernetII -> IPv4 -> TCP");
}

void expect_builder_identifier_layers() {
    ProtocolPathBuilder builder {};
    PFL_EXPECT(builder.push(LayerKey::ethernet_ii()));
    PFL_EXPECT(builder.push(LayerKey::mpls(102U)));
    PFL_EXPECT(builder.push(LayerKey::vlan(200U)));
    PFL_EXPECT(builder.push(LayerKey::ipv4()));
    PFL_EXPECT(builder.push(LayerKey::tcp()));

    const auto path = builder.to_path();
    const ProtocolPath expected {
        LayerKey::ethernet_ii(),
        LayerKey::mpls(102U),
        LayerKey::vlan(200U),
        LayerKey::ipv4(),
        LayerKey::tcp(),
    };
    PFL_EXPECT(path == expected);
}

void expect_builder_clear_and_reuse() {
    ProtocolPathBuilder builder {};
    PFL_EXPECT(builder.push(LayerKey::ethernet_ii()));
    PFL_EXPECT(builder.push(LayerKey::ipv4()));
    PFL_EXPECT(builder.push(LayerKey::tcp()));
    PFL_EXPECT(builder.size() == 3U);

    builder.clear();
    PFL_EXPECT(builder.empty());
    PFL_EXPECT(builder.size() == 0U);
    PFL_EXPECT(!builder.full());
    PFL_EXPECT(!builder.overflowed());

    PFL_EXPECT(builder.push(LayerKey::ethernet_ii()));
    PFL_EXPECT(builder.push(LayerKey::ipv6()));
    PFL_EXPECT(builder.push(LayerKey::udp()));

    const auto path = builder.to_path();
    PFL_EXPECT(format_protocol_path(path) == "EthernetII -> IPv6 -> UDP");
}

void expect_builder_capacity_and_overflow() {
    ProtocolPathBuilder builder {};

    for (std::size_t index = 0U; index < kMaxProtocolPathLayers; ++index) {
        const auto layer = (index % 2U) == 0U ? LayerKey::ethernet_ii() : LayerKey::ipv4();
        PFL_EXPECT(builder.push(layer));
    }

    PFL_EXPECT(builder.size() == kMaxProtocolPathLayers);
    PFL_EXPECT(builder.full());
    PFL_EXPECT(!builder.overflowed());

    const auto prefix_path = builder.to_path();
    PFL_EXPECT(prefix_path.size() == kMaxProtocolPathLayers);

    PFL_EXPECT(!builder.push(LayerKey::tcp()));
    PFL_EXPECT(builder.overflowed());
    PFL_EXPECT(builder.full());
    PFL_EXPECT(builder.size() == kMaxProtocolPathLayers);
    PFL_EXPECT(builder.to_path() == prefix_path);

    PFL_EXPECT(!builder.push(LayerKey::udp()));
    PFL_EXPECT(builder.overflowed());
    PFL_EXPECT(builder.size() == kMaxProtocolPathLayers);
    PFL_EXPECT(builder.to_path() == prefix_path);
}

void expect_decode_attaches_direct_and_shim_protocol_paths() {
    {
        const auto packet = make_ethernet_ipv4_tcp_packet(ipv4(192, 0, 2, 10), ipv4(198, 51, 100, 20), 49152, 443);
        const auto capture_path = write_temp_pcap(
            "pfl_protocol_path_direct_ipv4_tcp.pcap",
            make_classic_pcap({{100U, packet}})
        );
        const auto state = require_imported_capture_state(capture_path);
        PFL_EXPECT(require_packet_protocol_path_text(state, 0U) == "EthernetII -> IPv4 -> TCP");
    }

    {
        const auto state = require_imported_capture_state(fixture_path("parsing/sctp/16_sctp_vlan_ipv4_data_s1ap.pcap"));
        PFL_EXPECT(require_packet_protocol_path_text(state, 0U) == "EthernetII -> VLAN(vid=132) -> IPv4 -> SCTP");
    }

    {
        const auto state = require_imported_capture_state(fixture_path("parsing/mpls/01_mpls_ipv4_tcp_single_label.pcap"));
        PFL_EXPECT(require_packet_protocol_path_text(state, 0U) == "EthernetII -> MPLS(label=100) -> IPv4 -> TCP");
    }

    {
        const auto state = require_imported_capture_state(fixture_path("parsing/mpls/13_vlan_mpls_ipv4_tcp.pcap"));
        PFL_EXPECT(require_packet_protocol_path_text(state, 0U) == "EthernetII -> VLAN(vid=100) -> MPLS(label=500) -> IPv4 -> TCP");
    }

    {
        const auto state = require_imported_capture_state(fixture_path("parsing/mpls/14_qinq_mpls_ipv4_udp.pcap"));
        PFL_EXPECT(
            require_packet_protocol_path_text(state, 0U) ==
            "EthernetII -> VLAN(vid=100) -> VLAN(vid=200) -> MPLS(label=501) -> IPv4 -> UDP");
    }

    {
        const auto state = require_imported_capture_state(fixture_path("parsing/llc_snap/01_llc_snap_ipv4_tcp.pcap"));
        PFL_EXPECT(require_packet_protocol_path_text(state, 0U) == "IEEE 802.3 -> LLC/SNAP -> IPv4 -> TCP");
    }

    {
        const auto state = require_imported_capture_state(fixture_path("parsing/pppoe/01_pppoe_session_ipv4_tcp.pcap"));
        PFL_EXPECT(require_packet_protocol_path_text(state, 0U) == "EthernetII -> PPPoE -> PPP -> IPv4 -> TCP");
    }

    {
        const auto state = require_imported_capture_state(fixture_path("parsing/pbb/01_pbb_ipv4_tcp.pcap"));
        PFL_EXPECT(require_packet_protocol_path_text(state, 0U) == "EthernetII -> PBB(isid=0x123456) -> EthernetII -> IPv4 -> TCP");
    }

    {
        const auto state = require_imported_capture_state(fixture_path("parsing/pbb/08_pbb_inner_llc_snap_ipv4_udp.pcap"));
        PFL_EXPECT(
            require_packet_protocol_path_text(state, 0U) ==
            "EthernetII -> PBB(isid=0x123456) -> IEEE 802.3 -> LLC/SNAP -> IPv4 -> UDP");
    }

    {
        const auto state = require_imported_capture_state(fixture_path("parsing/mpls_pw/01_mpls_pw_eth_ipv4_tcp_no_cw.pcap"));
        PFL_EXPECT(
            require_packet_protocol_path_text(state, 0U) ==
            "EthernetII -> MPLS(label=24050) -> MPLS(label=16050) -> MPLS PW -> EthernetII -> IPv4 -> TCP");
    }

    {
        const auto state = require_imported_capture_state(fixture_path("parsing/mpls_pw/08_mpls_pw_eth_llc_snap_ipv4_udp_cw.pcap"));
        PFL_EXPECT(
            require_packet_protocol_path_text(state, 0U) ==
            "EthernetII -> MPLS(label=24050) -> MPLS(label=16050) -> MPLS PW -> IEEE 802.3 -> LLC/SNAP -> IPv4 -> UDP");
    }
}

void expect_terminal_control_protocols_do_not_appear_in_protocol_paths() {
    {
        const auto capture_path = write_temp_pcap(
            "pfl_protocol_path_arp_cleanup.pcap",
            make_classic_pcap({{100U, make_ethernet_arp_packet(ipv4(192, 168, 1, 10), ipv4(192, 168, 1, 1), 1U)}})
        );
        const auto state = require_imported_capture_state(capture_path);
        PFL_EXPECT(require_packet_protocol_path_text(state, 0U) == "EthernetII");
    }

    {
        const auto capture_path = write_temp_pcap(
            "pfl_protocol_path_icmp_cleanup.pcap",
            make_classic_pcap({{100U, make_ethernet_ipv4_icmp_packet(ipv4(10, 0, 0, 10), ipv4(10, 0, 0, 20), 8U, 0U)}})
        );
        const auto state = require_imported_capture_state(capture_path);
        PFL_EXPECT(require_packet_protocol_path_text(state, 0U) == "EthernetII -> IPv4");
    }

    {
        const auto ipv6_src = ipv6({0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10});
        const auto ipv6_dst = ipv6({0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x20});
        const auto capture_path = write_temp_pcap(
            "pfl_protocol_path_icmpv6_cleanup.pcap",
            make_classic_pcap({{100U, make_ethernet_ipv6_icmpv6_with_hop_by_hop_packet(ipv6_src, ipv6_dst, 128U, 0U)}})
        );
        const auto state = require_imported_capture_state(capture_path);
        PFL_EXPECT(require_packet_protocol_path_text(state, 0U) == "EthernetII -> IPv6");
    }
}

void expect_common_case_packets_resolve_to_owning_flow_protocol_path() {
    {
        CaptureSession session {};
        PFL_REQUIRE(session.open_capture(fixture_path("parsing/vxlan/01_vxlan_inner_ipv4_tcp.pcap")));
        const auto rows = session.list_flows();
        PFL_REQUIRE(rows.size() == 1U);
        const auto packets = session.flow_packets(0U);
        PFL_REQUIRE(packets.has_value());
        PFL_REQUIRE(!packets->empty());
        PFL_REQUIRE(rows[0].protocol_path_id != kInvalidProtocolPathId);
        PFL_EXPECT(require_packet_flow_protocol_path_id(session.state(), (*packets)[0].packet_index) == rows[0].protocol_path_id);
    }

    {
        CaptureSession session {};
        PFL_REQUIRE(session.open_capture(fixture_path("parsing/sctp/16_sctp_vlan_ipv4_data_s1ap.pcap")));
        const auto rows = session.list_flows();
        PFL_REQUIRE(rows.size() == 1U);
        const auto packets = session.flow_packets(0U);
        PFL_REQUIRE(packets.has_value());
        PFL_REQUIRE(!packets->empty());
        PFL_REQUIRE(rows[0].protocol_path_id != kInvalidProtocolPathId);
        PFL_EXPECT(require_packet_flow_protocol_path_id(session.state(), (*packets)[0].packet_index) == rows[0].protocol_path_id);
    }
}

void expect_decode_attaches_overlay_protocol_paths() {
    {
        const auto state = require_imported_capture_state(fixture_path("parsing/sctp/18_sctp_vxlan_inner_ipv4_data_s1ap.pcap"));
        PFL_EXPECT(
            require_packet_protocol_path_text(state, 0U) ==
            "EthernetII -> IPv4 -> UDP -> VXLAN(vni=132) -> EthernetII -> IPv4 -> SCTP");
    }

    {
        const auto state = require_imported_capture_state(fixture_path("parsing/sctp/19_sctp_geneve_inner_ipv4_data_m3ua.pcap"));
        PFL_EXPECT(
            require_packet_protocol_path_text(state, 0U) ==
            "EthernetII -> IPv4 -> UDP -> Geneve(vni=132) -> EthernetII -> IPv4 -> SCTP");
    }

    {
        const auto state = require_imported_capture_state(fixture_path("parsing/sctp/20_sctp_gtpu_inner_ipv4_data_s1ap.pcap"));
        PFL_EXPECT(
            require_packet_protocol_path_text(state, 0U) ==
            "EthernetII -> IPv4 -> UDP -> GTP-U(teid=0x01020384) -> IPv4 -> SCTP");
    }
}

void expect_same_inner_tuple_different_vni_splits_into_two_flows() {
    const auto state = require_imported_capture_state(fixture_path("parsing/vxlan/10_vxlan_same_inner_tuple_different_vni.pcap"));

    const auto connections = state.ipv4_connections.list();
    PFL_REQUIRE(connections.size() == 2U);

    const auto* first_packet = find_packet_ref(state, 0U);
    const auto* second_packet = find_packet_ref(state, 1U);
    PFL_REQUIRE(first_packet != nullptr);
    PFL_REQUIRE(second_packet != nullptr);
    const auto first_path_id = require_packet_flow_protocol_path_id(state, 0U);
    const auto second_path_id = require_packet_flow_protocol_path_id(state, 1U);
    PFL_EXPECT(first_path_id != second_path_id);

    const auto* first_path = state.protocol_path_registry.find(first_path_id);
    const auto* second_path = state.protocol_path_registry.find(second_path_id);
    PFL_REQUIRE(first_path != nullptr);
    PFL_REQUIRE(second_path != nullptr);
    PFL_EXPECT(format_protocol_path(*first_path) == "EthernetII -> IPv4 -> UDP -> VXLAN(vni=100) -> EthernetII -> IPv4 -> TCP");
    PFL_EXPECT(format_protocol_path(*second_path) == "EthernetII -> IPv4 -> UDP -> VXLAN(vni=200) -> EthernetII -> IPv4 -> TCP");
}

void expect_protocol_path_statistics_direct_tcp_prefixes() {
    const auto packet = make_ethernet_ipv4_tcp_packet(ipv4(192, 0, 2, 10), ipv4(198, 51, 100, 20), 49152, 443);
    const auto capture_path = write_temp_pcap(
        "pfl_protocol_path_stats_direct_ipv4_tcp.pcap",
        make_classic_pcap({{100U, packet}})
    );

    CaptureSession session {};
    PFL_REQUIRE(session.open_capture(capture_path));

    const auto summary = session.protocol_path_summary();
    PFL_EXPECT(summary.total_original_byte_count > 0U);
    expect_protocol_path_stats_row(summary, "EthernetII", 1U, 1U);
    expect_protocol_path_stats_row(summary, "EthernetII -> IPv4", 1U, 1U);
    expect_protocol_path_stats_row(summary, "EthernetII -> IPv4 -> TCP", 1U, 1U);
    expect_protocol_path_stats_layer_text(summary, "EthernetII", "Ethernet II");
    expect_protocol_path_stats_layer_text(summary, "EthernetII -> IPv4", "IPv4");
    expect_protocol_path_stats_layer_text(summary, "EthernetII -> IPv4 -> TCP", "TCP");
    const auto* terminal_row = find_protocol_path_stats_row(summary, "EthernetII -> IPv4 -> TCP");
    PFL_REQUIRE(terminal_row != nullptr);
    PFL_EXPECT(terminal_row->flow_count_text.find('%') != std::string::npos);
    PFL_EXPECT(terminal_row->packet_count_text.find('%') != std::string::npos);
    PFL_EXPECT(terminal_row->original_byte_count > 0U);
    PFL_EXPECT(terminal_row->original_byte_count_text.find('B') != std::string::npos);
    PFL_EXPECT(terminal_row->original_byte_count_text.find('%') != std::string::npos);
    PFL_EXPECT(terminal_row->flow_percent == 100.0);
    PFL_EXPECT(terminal_row->packet_percent == 100.0);
    PFL_EXPECT(terminal_row->original_byte_percent == 100.0);
}

void expect_protocol_path_statistics_kind_overview_merge_vxlan_vnis() {
    CaptureSession session {};
    PFL_REQUIRE(session.open_capture(fixture_path("parsing/vxlan/10_vxlan_same_inner_tuple_different_vni.pcap")));

    const auto summary = session.protocol_path_summary();
    expect_protocol_path_stats_row(summary, "EthernetII", 2U, 2U);
    expect_protocol_path_stats_row(summary, "EthernetII -> IPv4 -> UDP", 2U, 2U);
    expect_protocol_path_stats_row(
        summary,
        "EthernetII -> IPv4 -> UDP -> VXLAN",
        2U,
        2U
    );
    expect_protocol_path_stats_layer_text(summary, "EthernetII -> IPv4 -> UDP -> VXLAN", "VXLAN");
    expect_protocol_path_stats_row(summary, "EthernetII -> IPv4 -> UDP -> VXLAN -> EthernetII -> IPv4 -> TCP", 2U, 2U);
    expect_protocol_path_stats_membership(
        session,
        summary,
        ProtocolPathStatisticsMode::kind_overview,
        "EthernetII -> IPv4 -> UDP -> VXLAN",
        {0U, 1U}
    );
    expect_no_protocol_path_stats_row(summary, "EthernetII -> IPv4 -> UDP -> VXLAN(vni=100)");
    expect_no_protocol_path_stats_row(summary, "EthernetII -> IPv4 -> UDP -> VXLAN(vni=200)");
}

void expect_protocol_path_statistics_identity_tree_distinguish_vxlan_vnis() {
    CaptureSession session {};
    PFL_REQUIRE(session.open_capture(fixture_path("parsing/vxlan/10_vxlan_same_inner_tuple_different_vni.pcap")));

    const auto summary = session.protocol_path_summary(ProtocolPathStatisticsMode::identity_tree);
    expect_protocol_path_stats_row(summary, "EthernetII", 2U, 2U);
    expect_protocol_path_stats_row(summary, "EthernetII -> IPv4 -> UDP", 2U, 2U);
    expect_protocol_path_stats_row(summary, "EthernetII -> IPv4 -> UDP -> VXLAN(vni=100)", 1U, 1U);
    expect_protocol_path_stats_row(summary, "EthernetII -> IPv4 -> UDP -> VXLAN(vni=200)", 1U, 1U);
    expect_protocol_path_stats_layer_text(summary, "EthernetII -> IPv4 -> UDP -> VXLAN(vni=100)", "VXLAN (VNI 100)");
    expect_protocol_path_stats_layer_text(summary, "EthernetII -> IPv4 -> UDP -> VXLAN(vni=200)", "VXLAN (VNI 200)");
    expect_protocol_path_stats_membership(
        session,
        summary,
        ProtocolPathStatisticsMode::identity_tree,
        "EthernetII -> IPv4 -> UDP -> VXLAN(vni=100)",
        {0U}
    );
    expect_protocol_path_stats_membership(
        session,
        summary,
        ProtocolPathStatisticsMode::identity_tree,
        "EthernetII -> IPv4 -> UDP -> VXLAN(vni=200)",
        {1U}
    );
}

void expect_protocol_path_statistics_kind_overview_merge_gtpu_teids() {
    CaptureSession session {};
    PFL_REQUIRE(session.open_capture(fixture_path("parsing/gtpu/21_gtpu_same_inner_tuple_different_teid.pcap")));

    const auto summary = session.protocol_path_summary();
    expect_protocol_path_stats_row(summary, "EthernetII", 2U, 2U);
    expect_protocol_path_stats_row(summary, "EthernetII -> IPv4 -> UDP", 2U, 2U);
    expect_protocol_path_stats_row(summary, "EthernetII -> IPv4 -> UDP -> GTP-U", 2U, 2U);
    expect_protocol_path_stats_layer_text(summary, "EthernetII -> IPv4 -> UDP -> GTP-U", "GTP-U");
    expect_protocol_path_stats_membership(
        session,
        summary,
        ProtocolPathStatisticsMode::kind_overview,
        "EthernetII -> IPv4 -> UDP -> GTP-U",
        {0U, 1U}
    );
    expect_no_protocol_path_stats_row(summary, "EthernetII -> IPv4 -> UDP -> GTP-U(teid=0x01020304)");
    expect_no_protocol_path_stats_row(summary, "EthernetII -> IPv4 -> UDP -> GTP-U(teid=0x11223344)");
}

void expect_protocol_path_statistics_identity_tree_distinguish_gtpu_teids() {
    CaptureSession session {};
    PFL_REQUIRE(session.open_capture(fixture_path("parsing/gtpu/21_gtpu_same_inner_tuple_different_teid.pcap")));

    const auto summary = session.protocol_path_summary(ProtocolPathStatisticsMode::identity_tree);
    expect_protocol_path_stats_row(summary, "EthernetII -> IPv4 -> UDP -> GTP-U(teid=0x01020304)", 1U, 1U);
    expect_protocol_path_stats_row(summary, "EthernetII -> IPv4 -> UDP -> GTP-U(teid=0x11223344)", 1U, 1U);
    expect_protocol_path_stats_layer_text(summary, "EthernetII -> IPv4 -> UDP -> GTP-U(teid=0x01020304)", "GTP-U (TEID 0x01020304)");
    expect_protocol_path_stats_layer_text(summary, "EthernetII -> IPv4 -> UDP -> GTP-U(teid=0x11223344)", "GTP-U (TEID 0x11223344)");
    expect_protocol_path_stats_membership(
        session,
        summary,
        ProtocolPathStatisticsMode::identity_tree,
        "EthernetII -> IPv4 -> UDP -> GTP-U(teid=0x01020304)",
        {0U}
    );
    expect_protocol_path_stats_membership(
        session,
        summary,
        ProtocolPathStatisticsMode::identity_tree,
        "EthernetII -> IPv4 -> UDP -> GTP-U(teid=0x11223344)",
        {1U}
    );
}

void expect_ip_context_tree_splits_outer_identity_without_changing_existing_modes() {
    CaptureSession session {};
    PFL_REQUIRE(session.open_capture(fixture_path(
        "parsing/ip_encapsulation/13_same_inner_tuple_different_outer_ipv4_tunnels.pcap")));
    const auto flows = session.list_flows();
    PFL_REQUIRE(flows.size() == 2U);
    PFL_REQUIRE(std::holds_alternative<ConnectionKeyV4>(flows[0].key));
    PFL_REQUIRE(std::holds_alternative<ConnectionKeyV4>(flows[1].key));
    PFL_EXPECT(flows[0].protocol_path_id == flows[1].protocol_path_id);
    PFL_EXPECT(std::get<ConnectionKeyV4>(flows[0].key).non_terminal_ip_context_id !=
        std::get<ConnectionKeyV4>(flows[1].key).non_terminal_ip_context_id);
    std::optional<FlowIndex> expected_a_flow {};
    std::optional<FlowIndex> expected_b_flow {};
    for (std::size_t index = 0U; index < flows.size(); ++index) {
        const auto context_id = std::get<ConnectionKeyV4>(flows[index].key).non_terminal_ip_context_id;
        const auto* context = session.state().non_terminal_ip_context_registry.find(context_id);
        PFL_REQUIRE(context != nullptr);
        PFL_REQUIRE(context->size() == 1U);
        if ((*context)[0] == NonTerminalIpLevel::ipv4(ipv4(192, 0, 2, 60), ipv4(198, 51, 100, 60))) {
            expected_a_flow = static_cast<FlowIndex>(index);
        } else if ((*context)[0] == NonTerminalIpLevel::ipv4(ipv4(192, 0, 2, 61), ipv4(198, 51, 100, 61))) {
            expected_b_flow = static_cast<FlowIndex>(index);
        }
    }
    PFL_REQUIRE(expected_a_flow.has_value());
    PFL_REQUIRE(expected_b_flow.has_value());

    const auto kind = session.protocol_path_summary(ProtocolPathStatisticsMode::kind_overview);
    const auto identity = session.protocol_path_summary(ProtocolPathStatisticsMode::identity_tree);
    const auto terminal = session.protocol_path_summary(ProtocolPathStatisticsMode::terminal_paths);
    const auto enriched = session.protocol_path_summary(kIdentityTreeIpContextMode);
    constexpr std::string_view outer_path {"EthernetII -> IPv4"};
    constexpr std::string_view terminal_path {"EthernetII -> IPv4 -> IPv4 -> UDP"};
    expect_protocol_path_stats_row(kind, std::string {outer_path}, 2U, 2U);
    expect_protocol_path_stats_row(identity, std::string {outer_path}, 2U, 2U);
    expect_protocol_path_stats_layer_text(identity, std::string {outer_path}, "IPv4");
    expect_protocol_path_stats_row(terminal, std::string {terminal_path}, 2U, 2U);
    PFL_EXPECT(terminal.rows.size() == 1U);
    const auto* structural_outer = find_protocol_path_stats_row(identity, std::string {outer_path});
    PFL_REQUIRE(structural_outer != nullptr);
    PFL_EXPECT(session.protocol_path_summary_flow_indices(ProtocolPathStatisticsMode::identity_tree,
        structural_outer->node_id) == (std::vector<FlowIndex> {0U, 1U}));

    PFL_EXPECT(enriched.mode == kIdentityTreeIpContextMode);
    PFL_EXPECT(enriched.status == ProtocolPathStatisticsStatus::ok);
    PFL_EXPECT(enriched.flow_index_pool.empty());
    PFL_EXPECT(enriched.node_membership_ranges.empty());
    PFL_EXPECT(enriched.total_flow_count == 2U);
    PFL_EXPECT(enriched.total_packet_count == 2U);
    PFL_EXPECT(enriched.total_original_byte_count == flows[0].total_bytes + flows[1].total_bytes);
    const auto* root = find_context_stats_row(enriched, "EthernetII", "Ethernet II");
    const auto* outer_a = find_context_stats_row(enriched, outer_path,
        "IPv4 [192.0.2.60 <-> 198.51.100.60]");
    const auto* outer_b = find_context_stats_row(enriched, outer_path,
        "IPv4 [192.0.2.61 <-> 198.51.100.61]");
    PFL_EXPECT(root != nullptr);
    PFL_EXPECT(outer_a != nullptr);
    PFL_EXPECT(outer_b != nullptr);
    if (root == nullptr || outer_a == nullptr || outer_b == nullptr) {
        return;
    }
    PFL_EXPECT(root->flow_count == 2U);
    PFL_EXPECT(root->packet_count == 2U);
    PFL_EXPECT(root->original_byte_count == flows[0].total_bytes + flows[1].total_bytes);
    PFL_EXPECT(session.protocol_path_summary_flow_indices(kIdentityTreeIpContextMode, root->node_id) ==
        (std::vector<FlowIndex> {0U, 1U}));
    PFL_EXPECT(outer_a->parent_node_id == root->node_id);
    PFL_EXPECT(outer_b->parent_node_id == root->node_id);
    PFL_EXPECT(outer_a->path == structural_outer->path);
    PFL_EXPECT(outer_b->path == structural_outer->path);
    PFL_EXPECT(outer_a->non_terminal_ip_context_level ==
        NonTerminalIpLevel::ipv4(ipv4(192, 0, 2, 60), ipv4(198, 51, 100, 60)));
    PFL_EXPECT(outer_b->non_terminal_ip_context_level ==
        NonTerminalIpLevel::ipv4(ipv4(192, 0, 2, 61), ipv4(198, 51, 100, 61)));
    PFL_EXPECT(outer_a->flow_count == 1U && outer_b->flow_count == 1U);
    PFL_EXPECT(outer_a->packet_count == 1U && outer_b->packet_count == 1U);
    const auto a_members = session.protocol_path_summary_flow_indices(kIdentityTreeIpContextMode, outer_a->node_id);
    const auto b_members = session.protocol_path_summary_flow_indices(kIdentityTreeIpContextMode, outer_b->node_id);
    PFL_EXPECT(a_members == (std::vector<FlowIndex> {*expected_a_flow}));
    PFL_EXPECT(b_members == (std::vector<FlowIndex> {*expected_b_flow}));
    if (a_members.size() == 1U && b_members.size() == 1U) {
        PFL_EXPECT(a_members[0] != b_members[0]);
        PFL_EXPECT(a_members[0] < flows.size());
        PFL_EXPECT(b_members[0] < flows.size());
        if (a_members[0] < flows.size() && b_members[0] < flows.size()) {
            PFL_EXPECT(outer_a->original_byte_count == flows[a_members[0]].total_bytes);
            PFL_EXPECT(outer_b->original_byte_count == flows[b_members[0]].total_bytes);
        }
        PFL_EXPECT(outer_a->original_byte_count + outer_b->original_byte_count == root->original_byte_count);
    }
    for (const auto* outer : {outer_a, outer_b}) {
        const auto inner = std::find_if(enriched.rows.begin(), enriched.rows.end(), [&](const auto& row) {
            return row.parent_node_id == outer->node_id &&
                row.path_text == "EthernetII -> IPv4 -> IPv4" && row.layer_text == "IPv4";
        });
        PFL_EXPECT(inner != enriched.rows.end());
        if (inner != enriched.rows.end()) {
            const auto udp = std::find_if(enriched.rows.begin(), enriched.rows.end(), [&](const auto& row) {
                return row.parent_node_id == inner->node_id &&
                    std::string_view {row.path_text} == terminal_path &&
                    row.layer_text == "UDP";
            });
            PFL_EXPECT(udp != enriched.rows.end());
            PFL_EXPECT(session.protocol_path_summary_flow_indices(kIdentityTreeIpContextMode, inner->node_id) ==
                session.protocol_path_summary_flow_indices(kIdentityTreeIpContextMode, outer->node_id));
        }
    }
}

void expect_ip_context_tree_maps_nested_levels_and_preserves_prefix_membership() {
    CaptureSession session {};
    PFL_REQUIRE(session.open_capture(fixture_path(
        "parsing/ip_encapsulation/12_nested_ipv4_in_ipv4_in_ipv4_udp.pcap")));
    const auto summary = session.protocol_path_summary(kIdentityTreeIpContextMode);
    const auto* outer = find_context_stats_row(summary, "EthernetII -> IPv4",
        "IPv4 [192.0.2.60 <-> 198.51.100.60]");
    const auto* intermediate = find_context_stats_row(summary, "EthernetII -> IPv4 -> IPv4",
        "IPv4 [10.60.0.10 <-> 10.60.0.20]");
    const auto* terminal = find_context_stats_row(summary, "EthernetII -> IPv4 -> IPv4 -> IPv4", "IPv4");
    PFL_EXPECT(outer != nullptr);
    PFL_EXPECT(intermediate != nullptr);
    PFL_EXPECT(terminal != nullptr);
    if (outer == nullptr || intermediate == nullptr || terminal == nullptr) {
        return;
    }
    PFL_EXPECT(intermediate->parent_node_id == outer->node_id);
    PFL_EXPECT(terminal->parent_node_id == intermediate->node_id);
    PFL_EXPECT(outer->path.size() == 2U);
    PFL_EXPECT(intermediate->path.size() == 3U);
    PFL_EXPECT(terminal->path.size() == 4U);
    PFL_EXPECT(terminal->layer_text.find('[') == std::string::npos);
    PFL_EXPECT(outer->non_terminal_ip_context_level ==
        NonTerminalIpLevel::ipv4(ipv4(192, 0, 2, 60), ipv4(198, 51, 100, 60)));
    PFL_EXPECT(intermediate->non_terminal_ip_context_level ==
        NonTerminalIpLevel::ipv4(ipv4(10, 60, 0, 10), ipv4(10, 60, 0, 20)));
    PFL_EXPECT(!terminal->non_terminal_ip_context_level.has_value());
    PFL_EXPECT(session.protocol_path_summary_flow_indices(kIdentityTreeIpContextMode, outer->node_id) ==
        (std::vector<FlowIndex> {0U}));
    PFL_EXPECT(session.protocol_path_summary_flow_indices(kIdentityTreeIpContextMode, intermediate->node_id) ==
        (std::vector<FlowIndex> {0U}));
    const auto* udp = find_context_stats_row(summary,
        "EthernetII -> IPv4 -> IPv4 -> IPv4 -> UDP", "UDP");
    PFL_EXPECT(udp != nullptr);
    if (udp != nullptr) {
        PFL_EXPECT(udp->parent_node_id == terminal->node_id);
    }
}

void expect_ip_context_tree_resolves_intermediate_and_descendant_membership_on_demand() {
    CaptureSession session {};
    auto& state = session.state();
    const auto path_id = state.protocol_path_registry.intern(ProtocolPath {{
        LayerKey::ethernet_ii(), LayerKey::ipv4(), LayerKey::ipv4(), LayerKey::ipv4(), LayerKey::udp(),
    }});
    const auto outer_level = NonTerminalIpLevel::ipv4(
        ipv4(192, 0, 2, 60), ipv4(198, 51, 100, 60));
    const auto intermediate_a = NonTerminalIpLevel::ipv4(
        ipv4(10, 60, 0, 10), ipv4(10, 60, 0, 20));
    const auto intermediate_b = NonTerminalIpLevel::ipv4(
        ipv4(10, 61, 0, 10), ipv4(10, 61, 0, 20));
    const auto context_a_id = state.non_terminal_ip_context_registry.intern(
        NonTerminalIpContext {{outer_level, intermediate_a}});
    const auto context_b_id = state.non_terminal_ip_context_registry.intern(
        NonTerminalIpContext {{outer_level, intermediate_b}});
    const auto add_flow = [&](const NonTerminalIpContextId context_id, const std::uint64_t bytes) {
        auto& connection = state.ipv4_connections.get_or_create(ConnectionKeyV4 {
            .first = EndpointKeyV4 {.addr = ipv4(10, 70, 0, 10), .port = 53600U},
            .second = EndpointKeyV4 {.addr = ipv4(10, 70, 0, 20), .port = 443U},
            .protocol = ProtocolId::udp,
            .protocol_path_id = path_id,
            .non_terminal_ip_context_id = context_id,
        });
        connection.has_flow_a = true;
        connection.flow_a.packet_count = 1U;
        connection.packet_count = 1U;
        connection.total_bytes = bytes;
    };
    add_flow(context_a_id, 200U);
    add_flow(context_b_id, 100U);
    state.summary.packet_count = 2U;
    state.packet_statistics.total_packet_count = 2U;

    const auto summary = session.protocol_path_summary(kIdentityTreeIpContextMode);
    PFL_REQUIRE(summary.status == ProtocolPathStatisticsStatus::ok);
    PFL_EXPECT(summary.flow_index_pool.empty());
    PFL_EXPECT(summary.node_membership_ranges.empty());
    PFL_EXPECT(summary.total_flow_count == 2U);
    const auto* outer = find_context_stats_row(summary, "EthernetII -> IPv4",
        "IPv4 [192.0.2.60 <-> 198.51.100.60]");
    const auto* first = find_context_stats_row(summary, "EthernetII -> IPv4 -> IPv4",
        "IPv4 [10.60.0.10 <-> 10.60.0.20]");
    const auto* second = find_context_stats_row(summary, "EthernetII -> IPv4 -> IPv4",
        "IPv4 [10.61.0.10 <-> 10.61.0.20]");
    PFL_REQUIRE(outer != nullptr);
    PFL_REQUIRE(first != nullptr);
    PFL_REQUIRE(second != nullptr);
    PFL_EXPECT(outer->flow_count == 2U);
    PFL_EXPECT(outer->packet_count == 2U);
    PFL_EXPECT(first->flow_count == 1U && second->flow_count == 1U);
    PFL_EXPECT(first->parent_node_id == outer->node_id);
    PFL_EXPECT(second->parent_node_id == outer->node_id);
    PFL_EXPECT(session.protocol_path_summary_flow_indices(kIdentityTreeIpContextMode, outer->node_id) ==
        (std::vector<FlowIndex> {0U, 1U}));
    PFL_EXPECT(session.protocol_path_summary_flow_indices(kIdentityTreeIpContextMode, first->node_id) ==
        (std::vector<FlowIndex> {0U}));
    PFL_EXPECT(session.protocol_path_summary_flow_indices(kIdentityTreeIpContextMode, second->node_id) ==
        (std::vector<FlowIndex> {1U}));

    const auto terminal = std::find_if(summary.rows.begin(), summary.rows.end(), [&](const auto& row) {
        return row.parent_node_id == first->node_id && row.path.size() == 4U;
    });
    PFL_REQUIRE(terminal != summary.rows.end());
    PFL_EXPECT(!terminal->non_terminal_ip_context_level.has_value());
    const auto udp = std::find_if(summary.rows.begin(), summary.rows.end(), [&](const auto& row) {
        return row.parent_node_id == terminal->node_id && row.layer.kind == ProtocolLayerKind::udp;
    });
    PFL_REQUIRE(udp != summary.rows.end());
    PFL_EXPECT(session.protocol_path_summary_flow_indices(kIdentityTreeIpContextMode, udp->node_id) ==
        (std::vector<FlowIndex> {0U}));
    PFL_EXPECT(session.protocol_path_summary_flow_indices(
        kIdentityTreeIpContextMode, kInvalidProtocolPathStatisticsNodeId).empty());
    PFL_EXPECT(session.protocol_path_summary_flow_indices(kIdentityTreeIpContextMode, 9999U).empty());
}

void expect_ip_context_tree_terminal_membership_exhausts_context() {
    CaptureSession session {};
    auto& state = session.state();
    const auto native_path_id = state.protocol_path_registry.intern(ProtocolPath {{
        LayerKey::ethernet_ii(), LayerKey::ipv4(), LayerKey::udp(),
    }});
    const auto short_tunnel_path_id = state.protocol_path_registry.intern(ProtocolPath {{
        LayerKey::ethernet_ii(), LayerKey::ipv4(), LayerKey::ipv4(), LayerKey::udp(),
    }});
    const auto deep_tunnel_path_id = state.protocol_path_registry.intern(ProtocolPath {{
        LayerKey::ethernet_ii(), LayerKey::ipv4(), LayerKey::ipv4(), LayerKey::ipv4(), LayerKey::udp(),
    }});
    const auto outer_level = NonTerminalIpLevel::ipv4(
        ipv4(192, 0, 2, 60), ipv4(198, 51, 100, 60));
    const auto intermediate_level = NonTerminalIpLevel::ipv4(
        ipv4(10, 60, 0, 10), ipv4(10, 60, 0, 20));
    const auto outer_context_id = state.non_terminal_ip_context_registry.intern(
        NonTerminalIpContext {{outer_level}});
    const auto deep_context_id = state.non_terminal_ip_context_registry.intern(
        NonTerminalIpContext {{outer_level, intermediate_level}});
    const auto add_flow = [&](const ProtocolPathId path_id, const NonTerminalIpContextId context_id) {
        auto& connection = state.ipv4_connections.get_or_create(ConnectionKeyV4 {
            .first = EndpointKeyV4 {.addr = ipv4(203, 0, 113, 10), .port = 53600U},
            .second = EndpointKeyV4 {.addr = ipv4(203, 0, 113, 20), .port = 443U},
            .protocol = ProtocolId::udp,
            .protocol_path_id = path_id,
            .non_terminal_ip_context_id = context_id,
        });
        connection.has_flow_a = true;
        connection.flow_a.packet_count = 1U;
        connection.packet_count = 1U;
        connection.total_bytes = 100U;
    };
    add_flow(native_path_id, kEmptyNonTerminalIpContextId);
    add_flow(short_tunnel_path_id, outer_context_id);
    add_flow(deep_tunnel_path_id, deep_context_id);
    state.summary.packet_count = 3U;
    state.packet_statistics.total_packet_count = 3U;

    const auto connections = session_detail::list_connections(state);
    PFL_REQUIRE(connections.size() == 3U);
    std::optional<FlowIndex> native_index {};
    std::optional<FlowIndex> short_index {};
    std::optional<FlowIndex> deep_index {};
    for (std::size_t index = 0U; index < connections.size(); ++index) {
        PFL_REQUIRE(connections[index].ipv4 != nullptr);
        const auto path_id = connections[index].ipv4->key.protocol_path_id;
        if (path_id == native_path_id) {
            native_index = static_cast<FlowIndex>(index);
        } else if (path_id == short_tunnel_path_id) {
            short_index = static_cast<FlowIndex>(index);
        } else if (path_id == deep_tunnel_path_id) {
            deep_index = static_cast<FlowIndex>(index);
        }
    }
    PFL_REQUIRE(native_index.has_value());
    PFL_REQUIRE(short_index.has_value());
    PFL_REQUIRE(deep_index.has_value());

    const auto summary = session.protocol_path_summary(kIdentityTreeIpContextMode);
    PFL_REQUIRE(summary.status == ProtocolPathStatisticsStatus::ok);
    PFL_EXPECT(summary.flow_index_pool.empty());
    PFL_EXPECT(summary.node_membership_ranges.empty());
    const auto* root = find_context_stats_row(summary, "EthernetII", "Ethernet II");
    const auto* native_ip = find_context_stats_row(summary, "EthernetII -> IPv4", "IPv4");
    const auto* outer = find_context_stats_row(summary, "EthernetII -> IPv4",
        "IPv4 [192.0.2.60 <-> 198.51.100.60]");
    const auto* short_terminal = find_context_stats_row(summary, "EthernetII -> IPv4 -> IPv4", "IPv4");
    const auto* intermediate = find_context_stats_row(summary, "EthernetII -> IPv4 -> IPv4",
        "IPv4 [10.60.0.10 <-> 10.60.0.20]");
    const auto* short_udp = find_context_stats_row(summary, "EthernetII -> IPv4 -> IPv4 -> UDP", "UDP");
    PFL_REQUIRE(root != nullptr);
    PFL_REQUIRE(native_ip != nullptr);
    PFL_REQUIRE(outer != nullptr);
    PFL_REQUIRE(short_terminal != nullptr);
    PFL_REQUIRE(intermediate != nullptr);
    PFL_REQUIRE(short_udp != nullptr);
    PFL_EXPECT(session.protocol_path_summary_flow_indices(kIdentityTreeIpContextMode, root->node_id).size() == 3U);
    PFL_EXPECT(session.protocol_path_summary_flow_indices(kIdentityTreeIpContextMode, native_ip->node_id) ==
        (std::vector<FlowIndex> {*native_index}));
    const auto outer_members = session.protocol_path_summary_flow_indices(kIdentityTreeIpContextMode, outer->node_id);
    PFL_EXPECT(outer_members.size() == 2U);
    PFL_EXPECT(std::find(outer_members.begin(), outer_members.end(), *short_index) != outer_members.end());
    PFL_EXPECT(std::find(outer_members.begin(), outer_members.end(), *deep_index) != outer_members.end());
    PFL_EXPECT(session.protocol_path_summary_flow_indices(kIdentityTreeIpContextMode, short_terminal->node_id) ==
        (std::vector<FlowIndex> {*short_index}));
    PFL_EXPECT(session.protocol_path_summary_flow_indices(kIdentityTreeIpContextMode, short_udp->node_id) ==
        (std::vector<FlowIndex> {*short_index}));
    PFL_EXPECT(session.protocol_path_summary_flow_indices(kIdentityTreeIpContextMode, intermediate->node_id) ==
        (std::vector<FlowIndex> {*deep_index}));
}

void expect_ip_context_tree_maps_outer_ipv6_without_decorating_terminal_ipv4() {
    CaptureSession session {};
    PFL_REQUIRE(session.open_capture(fixture_path("parsing/ip_encapsulation/06_ipv4_in_ipv6_udp.pcap")));
    const auto summary = session.protocol_path_summary(kIdentityTreeIpContextMode);
    const auto outer = std::find_if(summary.rows.begin(), summary.rows.end(), [](const auto& row) {
        return row.path_text == "EthernetII -> IPv6" &&
            row.layer_text.find("2001:") != std::string::npos &&
            row.layer_text.find(" <-> ") != std::string::npos;
    });
    PFL_EXPECT(outer != summary.rows.end());
    if (outer != summary.rows.end()) {
        PFL_EXPECT(outer->non_terminal_ip_context_level == NonTerminalIpLevel::ipv6(
            std::array<std::uint8_t, 16> {0x20, 0x01, 0x0d, 0xb8, 0, 0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1},
            std::array<std::uint8_t, 16> {0x20, 0x01, 0x0d, 0xb8, 0, 0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2}));
        PFL_EXPECT(outer->layer_text == "IPv6 [2001:db8:60::1 <-> 2001:db8:60::2]");
    }
    const auto* terminal = find_context_stats_row(summary, "EthernetII -> IPv6 -> IPv4", "IPv4");
    PFL_EXPECT(terminal != nullptr);
    if (outer != summary.rows.end() && terminal != nullptr) {
        PFL_EXPECT(terminal->parent_node_id == outer->node_id);
        PFL_EXPECT(terminal->layer_text.find('[') == std::string::npos);
        PFL_EXPECT(!terminal->non_terminal_ip_context_level.has_value());
    }
}

void expect_ip_context_tree_empty_context_remains_available() {
    CaptureSession session {};
    PFL_REQUIRE(session.open_capture(fixture_path("parsing/packet_byte_views/01_ethernet_ipv4_udp.pcap")));
    PFL_EXPECT(session.unrecognized_packet_count() == 0U);
    const auto identity = session.protocol_path_summary(ProtocolPathStatisticsMode::identity_tree);
    const auto enriched = session.protocol_path_summary(kIdentityTreeIpContextMode);
    PFL_EXPECT(enriched.status == ProtocolPathStatisticsStatus::ok);
    PFL_EXPECT(!enriched.rows.empty());
    PFL_EXPECT(enriched.total_flow_count == identity.total_flow_count);
    PFL_EXPECT(enriched.total_packet_count == identity.total_packet_count);
    PFL_EXPECT(enriched.rows.size() == identity.rows.size());
    for (std::size_t index = 0U; index < std::min(enriched.rows.size(), identity.rows.size()); ++index) {
        PFL_EXPECT(enriched.rows[index].path == identity.rows[index].path);
        PFL_EXPECT(enriched.rows[index].layer_text == identity.rows[index].layer_text);
        PFL_EXPECT(enriched.rows[index].packet_percent == identity.rows[index].packet_percent);
        PFL_EXPECT(enriched.rows[index].packet_count_text == identity.rows[index].packet_count_text);
    }
}

void expect_ip_context_tree_rejects_incomplete_retained_context() {
    ProtocolPathRegistry path_registry {};
    NonTerminalIpContextRegistry context_registry {};
    const auto one_level_id = context_registry.intern(NonTerminalIpContext {{
        NonTerminalIpLevel::ipv4(ipv4(192, 0, 2, 60), ipv4(198, 51, 100, 60)),
    }});
    const auto two_level_id = context_registry.intern(NonTerminalIpContext {{
        NonTerminalIpLevel::ipv4(ipv4(192, 0, 2, 60), ipv4(198, 51, 100, 60)),
        NonTerminalIpLevel::ipv4(ipv4(10, 60, 0, 10), ipv4(10, 60, 0, 20)),
    }});
    const auto three_ip_path_id = path_registry.intern(ProtocolPath {{
        LayerKey::ethernet_ii(), LayerKey::ipv4(), LayerKey::ipv4(), LayerKey::ipv4(), LayerKey::udp(),
    }});
    const auto two_ip_path_id = path_registry.intern(ProtocolPath {{
        LayerKey::ethernet_ii(), LayerKey::ipv4(), LayerKey::ipv4(), LayerKey::udp(),
    }});
    const auto one_ip_path_id = path_registry.intern(ProtocolPath {{
        LayerKey::ethernet_ii(), LayerKey::ipv4(), LayerKey::udp(),
    }});
    const auto summarize = [&](const ProtocolPathId path_id, const NonTerminalIpContextId context_id) {
        const std::array<session_detail::CanonicalFlowMetadata, 1U> flows {{
            {.protocol_path_id = path_id, .non_terminal_ip_context_id = context_id,
                .packet_count = 1U, .total_bytes = 64U},
        }};
        return session_detail::build_protocol_path_summary_with_ip_context(
            path_registry, context_registry, CaptureImportSettingsSnapshot {}, 1U, flows);
    };

    for (const auto& summary : {
            summarize(three_ip_path_id, one_level_id),
            summarize(two_ip_path_id, kEmptyNonTerminalIpContextId),
            summarize(two_ip_path_id, two_level_id),
        }) {
        PFL_EXPECT(summary.status == ProtocolPathStatisticsStatus::missing_non_terminal_ip_context);
        PFL_EXPECT(summary.rows.empty());
    }
    const auto valid_empty = summarize(one_ip_path_id, kEmptyNonTerminalIpContextId);
    PFL_EXPECT(valid_empty.status == ProtocolPathStatisticsStatus::ok);
    PFL_EXPECT(valid_empty.rows.size() == 3U);
}

void expect_ip_context_tree_reports_ignored_import_metadata_raw_and_indexed() {
    const auto index_path = std::filesystem::temp_directory_path() / "pfl_ip_context_tree_ignored.idx";
    std::filesystem::remove(index_path);
    CaptureSession raw {};
    PFL_REQUIRE(raw.open_capture(
        fixture_path("parsing/ip_encapsulation/13_same_inner_tuple_different_outer_ipv4_tunnels.pcap"),
        non_terminal_ip_agnostic_import_options()));
    const auto raw_summary = raw.protocol_path_summary(kIdentityTreeIpContextMode);
    PFL_EXPECT(raw_summary.status == ProtocolPathStatisticsStatus::non_terminal_ip_metadata_unavailable);
    PFL_EXPECT(raw_summary.rows.empty());
    PFL_REQUIRE(raw.save_index(index_path));

    CaptureSession indexed {};
    PFL_REQUIRE(indexed.load_index(index_path));
    const auto indexed_summary = indexed.protocol_path_summary(kIdentityTreeIpContextMode);
    PFL_EXPECT(indexed_summary.status == raw_summary.status);
    PFL_EXPECT(indexed_summary.rows.empty());
}

void expect_protocol_path_statistics_preserve_nested_mpls_prefixes_in_kind_overview() {
    CaptureSession session {};
    PFL_REQUIRE(session.open_capture(fixture_path("parsing/mpls/05_mpls_ipv4_tcp_two_labels.pcap")));

    const auto summary = session.protocol_path_summary();
    expect_protocol_path_stats_row(summary, "EthernetII", 1U, 1U);
    expect_protocol_path_stats_row(summary, "EthernetII -> MPLS", 1U, 1U);
    expect_protocol_path_stats_row(summary, "EthernetII -> MPLS -> MPLS", 1U, 1U);
    expect_protocol_path_stats_row(summary, "EthernetII -> MPLS -> MPLS -> IPv4", 1U, 1U);
    expect_protocol_path_stats_row(summary, "EthernetII -> MPLS -> MPLS -> IPv4 -> TCP", 1U, 1U);
    expect_protocol_path_stats_layer_text(summary, "EthernetII -> MPLS", "MPLS");
    expect_protocol_path_stats_layer_text(summary, "EthernetII -> MPLS -> MPLS", "MPLS");
    expect_protocol_path_stats_membership(
        session,
        summary,
        ProtocolPathStatisticsMode::kind_overview,
        "EthernetII -> MPLS -> MPLS",
        {0U}
    );
}

void expect_protocol_path_statistics_cover_new_shim_layers() {
    const auto one_flow = std::vector<FlowIndex> {0U};

    {
        CaptureSession session {};
        PFL_REQUIRE(session.open_capture(fixture_path("parsing/llc_snap/01_llc_snap_ipv4_tcp.pcap")));
        const auto summary = session.protocol_path_summary();
        expect_protocol_path_stats_row(summary, "IEEE 802.3 -> LLC/SNAP -> IPv4 -> TCP", 1U, 1U);
        expect_protocol_path_stats_layer_text(summary, "IEEE 802.3 -> LLC/SNAP", "LLC/SNAP");
        expect_protocol_path_stats_membership(
            session,
            summary,
            ProtocolPathStatisticsMode::kind_overview,
            "IEEE 802.3 -> LLC/SNAP",
            one_flow
        );
    }

    {
        CaptureSession session {};
        PFL_REQUIRE(session.open_capture(fixture_path("parsing/pppoe/01_pppoe_session_ipv4_tcp.pcap")));
        const auto summary = session.protocol_path_summary();
        expect_protocol_path_stats_row(summary, "EthernetII -> PPPoE -> PPP -> IPv4 -> TCP", 1U, 1U);
        expect_protocol_path_stats_layer_text(summary, "EthernetII -> PPPoE", "PPPoE");
        expect_protocol_path_stats_layer_text(summary, "EthernetII -> PPPoE -> PPP", "PPP");
        expect_protocol_path_stats_membership(
            session,
            summary,
            ProtocolPathStatisticsMode::kind_overview,
            "EthernetII -> PPPoE -> PPP",
            one_flow
        );
    }

    {
        CaptureSession session {};
        PFL_REQUIRE(session.open_capture(fixture_path("parsing/pbb/01_pbb_ipv4_tcp.pcap")));
        const auto kind_summary = session.protocol_path_summary();
        const auto identity_summary = session.protocol_path_summary(ProtocolPathStatisticsMode::identity_tree);
        expect_protocol_path_stats_row(kind_summary, "EthernetII -> PBB -> EthernetII -> IPv4 -> TCP", 1U, 1U);
        expect_protocol_path_stats_layer_text(kind_summary, "EthernetII -> PBB", "PBB");
        expect_protocol_path_stats_membership(
            session,
            kind_summary,
            ProtocolPathStatisticsMode::kind_overview,
            "EthernetII -> PBB",
            one_flow
        );
        expect_protocol_path_stats_row(identity_summary, "EthernetII -> PBB(isid=0x123456) -> EthernetII -> IPv4 -> TCP", 1U, 1U);
        expect_protocol_path_stats_layer_text(identity_summary, "EthernetII -> PBB(isid=0x123456)", "PBB (I-SID 0x123456)");
        expect_protocol_path_stats_membership(
            session,
            identity_summary,
            ProtocolPathStatisticsMode::identity_tree,
            "EthernetII -> PBB(isid=0x123456)",
            one_flow
        );
    }

    {
        CaptureSession session {};
        PFL_REQUIRE(session.open_capture(fixture_path("parsing/mpls_pw/01_mpls_pw_eth_ipv4_tcp_no_cw.pcap")));
        const auto summary = session.protocol_path_summary();
        expect_protocol_path_stats_row(summary, "EthernetII -> MPLS -> MPLS -> MPLS PW -> EthernetII -> IPv4 -> TCP", 1U, 1U);
        expect_protocol_path_stats_layer_text(summary, "EthernetII -> MPLS -> MPLS -> MPLS PW", "MPLS PW");
        expect_protocol_path_stats_membership(
            session,
            summary,
            ProtocolPathStatisticsMode::kind_overview,
            "EthernetII -> MPLS -> MPLS -> MPLS PW",
            one_flow
        );
    }
}

void expect_macsec_does_not_fabricate_flow_paths() {
    CaptureSession session {};
    PFL_REQUIRE(session.open_capture(fixture_path("parsing/macsec/01_macsec_basic_no_sci.pcap")));
    PFL_EXPECT(session.list_flows().empty());
    PFL_EXPECT(session.unrecognized_packet_count() == 1U);
    PFL_EXPECT(session.protocol_path_summary().rows.empty());
}

void expect_protocol_path_statistics_terminal_paths_only() {
    CaptureSession session {};
    PFL_REQUIRE(session.open_capture(fixture_path("parsing/vxlan/10_vxlan_same_inner_tuple_different_vni.pcap")));

    const auto summary = session.protocol_path_summary(ProtocolPathStatisticsMode::terminal_paths);
    PFL_EXPECT(summary.rows.size() == 2U);
    expect_no_protocol_path_stats_row(summary, "EthernetII");
    expect_no_protocol_path_stats_row(summary, "EthernetII -> IPv4 -> UDP");

    const auto* first_terminal = find_protocol_path_stats_row(
        summary,
        "EthernetII -> IPv4 -> UDP -> VXLAN(vni=100) -> EthernetII -> IPv4 -> TCP"
    );
    const auto* second_terminal = find_protocol_path_stats_row(
        summary,
        "EthernetII -> IPv4 -> UDP -> VXLAN(vni=200) -> EthernetII -> IPv4 -> TCP"
    );
    PFL_REQUIRE(first_terminal != nullptr);
    PFL_REQUIRE(second_terminal != nullptr);
    PFL_EXPECT(first_terminal->depth == 0U);
    PFL_EXPECT(second_terminal->depth == 0U);
    PFL_EXPECT(first_terminal->layer_text == first_terminal->path_text);
    PFL_EXPECT(second_terminal->layer_text == second_terminal->path_text);
    const auto first_terminal_flow = std::vector<FlowIndex> {0U};
    const auto second_terminal_flow = std::vector<FlowIndex> {1U};
    PFL_EXPECT(session.protocol_path_summary_flow_indices(ProtocolPathStatisticsMode::terminal_paths, first_terminal->node_id)
        == first_terminal_flow);
    PFL_EXPECT(session.protocol_path_summary_flow_indices(ProtocolPathStatisticsMode::terminal_paths, second_terminal->node_id)
        == second_terminal_flow);
}

void expect_protocol_path_statistics_tree_metadata() {
    CaptureSession session {};
    PFL_REQUIRE(session.open_capture(fixture_path("parsing/vxlan/10_vxlan_same_inner_tuple_different_vni.pcap")));

    for (const auto mode : {ProtocolPathStatisticsMode::kind_overview, ProtocolPathStatisticsMode::identity_tree}) {
        const auto summary = session.protocol_path_summary(mode);
        std::set<std::uint64_t> seen_node_ids {};
        for (const auto& row : summary.rows) {
            PFL_EXPECT(row.node_id != kInvalidProtocolPathStatisticsNodeId);
            PFL_EXPECT(seen_node_ids.insert(row.node_id).second);
            if (row.parent_node_id != kInvalidProtocolPathStatisticsNodeId) {
                const auto* parent = find_protocol_path_stats_row_by_node_id(summary, row.parent_node_id);
                PFL_REQUIRE(parent != nullptr);
                PFL_EXPECT(parent->depth + 1U == row.depth);
                PFL_EXPECT(parent->path.size() + 1U == row.path.size());
                PFL_EXPECT(parent->has_children);
            } else {
                PFL_EXPECT(row.depth == 0U);
            }
        }

        const auto* root = find_protocol_path_stats_row(summary, "EthernetII");
        PFL_REQUIRE(root != nullptr);
        PFL_EXPECT(root->parent_node_id == kInvalidProtocolPathStatisticsNodeId);
        PFL_EXPECT(root->has_children);

        const auto* ipv4 = find_protocol_path_stats_row(summary, "EthernetII -> IPv4");
        PFL_REQUIRE(ipv4 != nullptr);
        PFL_EXPECT(ipv4->parent_node_id == root->node_id);
        PFL_EXPECT(ipv4->has_children);
    }
}

void expect_protocol_path_statistics_terminal_metadata_is_flat() {
    CaptureSession session {};
    PFL_REQUIRE(session.open_capture(fixture_path("parsing/vxlan/10_vxlan_same_inner_tuple_different_vni.pcap")));

    const auto summary = session.protocol_path_summary(ProtocolPathStatisticsMode::terminal_paths);
    for (const auto& row : summary.rows) {
        PFL_EXPECT(row.node_id != kInvalidProtocolPathStatisticsNodeId);
        PFL_EXPECT(row.parent_node_id == kInvalidProtocolPathStatisticsNodeId);
        PFL_EXPECT(!row.has_children);
        PFL_EXPECT(row.depth == 0U);
    }
}

void expect_protocol_path_statistics_survive_index_roundtrip() {
    const auto capture_path = fixture_path("parsing/vxlan/10_vxlan_same_inner_tuple_different_vni.pcap");
    const auto index_path = std::filesystem::temp_directory_path() / "pfl_protocol_path_stats_roundtrip.idx";
    std::filesystem::remove(index_path);

    CaptureSession imported_session {};
    PFL_REQUIRE(imported_session.open_capture(capture_path));
    const auto imported_kind_summary = imported_session.protocol_path_summary(ProtocolPathStatisticsMode::kind_overview);
    const auto imported_identity_summary = imported_session.protocol_path_summary(ProtocolPathStatisticsMode::identity_tree);
    const auto imported_terminal_summary = imported_session.protocol_path_summary(ProtocolPathStatisticsMode::terminal_paths);
    PFL_REQUIRE(imported_session.save_index(index_path));

    CaptureSession loaded_session {};
    PFL_REQUIRE(loaded_session.load_index(index_path));
    const auto loaded_kind_summary = loaded_session.protocol_path_summary(ProtocolPathStatisticsMode::kind_overview);
    const auto loaded_identity_summary = loaded_session.protocol_path_summary(ProtocolPathStatisticsMode::identity_tree);
    const auto loaded_terminal_summary = loaded_session.protocol_path_summary(ProtocolPathStatisticsMode::terminal_paths);

    const std::array summaries {
        std::pair {std::cref(imported_kind_summary), std::cref(loaded_kind_summary)},
        std::pair {std::cref(imported_identity_summary), std::cref(loaded_identity_summary)},
        std::pair {std::cref(imported_terminal_summary), std::cref(loaded_terminal_summary)},
    };

    for (const auto& [imported_summary, loaded_summary] : summaries) {
        PFL_EXPECT(imported_summary.get().mode == loaded_summary.get().mode);
        PFL_EXPECT(imported_summary.get().total_flow_count == loaded_summary.get().total_flow_count);
        PFL_EXPECT(imported_summary.get().total_packet_count == loaded_summary.get().total_packet_count);
        PFL_EXPECT(imported_summary.get().total_original_byte_count == loaded_summary.get().total_original_byte_count);
        PFL_EXPECT(imported_summary.get().rows.size() == loaded_summary.get().rows.size());
        for (const auto& row : imported_summary.get().rows) {
            const auto* loaded_row = find_protocol_path_stats_row(loaded_summary.get(), row.path_text);
            PFL_REQUIRE(loaded_row != nullptr);
            PFL_EXPECT(loaded_row->node_id == row.node_id);
            PFL_EXPECT(loaded_row->parent_node_id == row.parent_node_id);
            PFL_EXPECT(loaded_row->depth == row.depth);
            PFL_EXPECT(loaded_row->layer_text == row.layer_text);
            PFL_EXPECT(loaded_row->has_children == row.has_children);
            PFL_EXPECT(loaded_row->flow_count == row.flow_count);
            PFL_EXPECT(loaded_row->packet_count == row.packet_count);
            PFL_EXPECT(loaded_row->original_byte_count == row.original_byte_count);
            PFL_EXPECT(loaded_row->is_terminal == row.is_terminal);
            PFL_EXPECT(loaded_row->compact_text == row.compact_text);
            PFL_EXPECT(loaded_row->flow_count_text == row.flow_count_text);
            PFL_EXPECT(loaded_row->packet_count_text == row.packet_count_text);
            PFL_EXPECT(loaded_row->original_byte_percent == row.original_byte_percent);
            PFL_EXPECT(loaded_row->original_byte_count_text == row.original_byte_count_text);
            PFL_EXPECT(
                loaded_session.protocol_path_summary_flow_indices(loaded_summary.get().mode, loaded_row->node_id) ==
                imported_session.protocol_path_summary_flow_indices(imported_summary.get().mode, row.node_id)
            );
        }
    }
}

void expect_ip_context_tree_raw_index_parity_without_source_attachment() {
    const auto capture_path = std::filesystem::temp_directory_path() / "pfl_ip_context_tree_roundtrip_source.pcap";
    const auto index_path = std::filesystem::temp_directory_path() / "pfl_ip_context_tree_roundtrip.idx";
    std::filesystem::remove(index_path);
    PFL_REQUIRE(std::filesystem::copy_file(
        fixture_path("parsing/ip_encapsulation/13_same_inner_tuple_different_outer_ipv4_tunnels.pcap"),
        capture_path, std::filesystem::copy_options::overwrite_existing));

    CaptureProtocolPathSummary raw_summary {};
    std::vector<std::vector<FlowIndex>> raw_memberships {};
    {
        CaptureSession raw {};
        PFL_REQUIRE(raw.open_capture(capture_path));
        raw_summary = raw.protocol_path_summary(kIdentityTreeIpContextMode);
        for (const auto& row : raw_summary.rows) {
            raw_memberships.push_back(raw.protocol_path_summary_flow_indices(kIdentityTreeIpContextMode, row.node_id));
        }
        PFL_REQUIRE(raw.save_index(index_path));
    }
    PFL_REQUIRE(std::filesystem::remove(capture_path));

    CaptureSession indexed {};
    PFL_REQUIRE(indexed.load_index(index_path));
    const auto indexed_summary = indexed.protocol_path_summary(kIdentityTreeIpContextMode);
    PFL_EXPECT(raw_summary.status == ProtocolPathStatisticsStatus::ok);
    PFL_EXPECT(indexed_summary.status == raw_summary.status);
    PFL_EXPECT(raw_summary.flow_index_pool.empty());
    PFL_EXPECT(raw_summary.node_membership_ranges.empty());
    PFL_EXPECT(indexed_summary.flow_index_pool.empty());
    PFL_EXPECT(indexed_summary.node_membership_ranges.empty());
    PFL_EXPECT(indexed_summary.mode == raw_summary.mode);
    PFL_EXPECT(indexed_summary.total_flow_count == raw_summary.total_flow_count);
    PFL_EXPECT(indexed_summary.total_packet_count == raw_summary.total_packet_count);
    PFL_EXPECT(indexed_summary.total_original_byte_count == raw_summary.total_original_byte_count);
    PFL_EXPECT(indexed_summary.rows.size() == raw_summary.rows.size());
    PFL_EXPECT(session_detail::format_protocol_path_tree_text(indexed_summary) ==
        session_detail::format_protocol_path_tree_text(raw_summary));
    for (std::size_t index = 0U; index < std::min(raw_summary.rows.size(), indexed_summary.rows.size()); ++index) {
        const auto& raw_row = raw_summary.rows[index];
        const auto& indexed_row = indexed_summary.rows[index];
        PFL_EXPECT(indexed_row.path == raw_row.path);
        PFL_EXPECT(indexed_row.layer_text == raw_row.layer_text);
        PFL_EXPECT(indexed_row.non_terminal_ip_context_level == raw_row.non_terminal_ip_context_level);
        PFL_EXPECT(indexed_row.parent_node_id == raw_row.parent_node_id);
        PFL_EXPECT(indexed_row.flow_count == raw_row.flow_count);
        PFL_EXPECT(indexed_row.packet_count == raw_row.packet_count);
        PFL_EXPECT(indexed_row.original_byte_count == raw_row.original_byte_count);
        PFL_EXPECT(indexed.protocol_path_summary_flow_indices(kIdentityTreeIpContextMode, indexed_row.node_id) ==
            raw_memberships[index]);
    }
    PFL_EXPECT(find_context_stats_row(raw_summary, "EthernetII -> IPv4",
        "IPv4 [192.0.2.60 <-> 198.51.100.60]") != nullptr);
    PFL_EXPECT(find_context_stats_row(indexed_summary, "EthernetII -> IPv4",
        "IPv4 [192.0.2.61 <-> 198.51.100.61]") != nullptr);
}

void expect_ip_context_tree_packet_percent_includes_unrecognized_packets() {
    const auto capture_path = write_temp_pcap(
        "pfl_ip_context_tree_unrecognized_denominator.pcap",
        make_classic_pcap({
            {100U, make_ethernet_ipv4_tcp_packet(
                ipv4(192, 0, 2, 10), ipv4(198, 51, 100, 20), 49152, 443)},
            {200U, std::vector<std::uint8_t> {
                0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
                0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
                0x12, 0x34, 0xde, 0xad, 0xbe, 0xef,
            }},
        }));
    const auto index_path = std::filesystem::temp_directory_path() /
        "pfl_ip_context_tree_unrecognized_denominator.idx";
    std::filesystem::remove(index_path);

    CaptureProtocolPathSummary raw_summary {};
    {
        CaptureSession raw {};
        PFL_REQUIRE(raw.open_capture(capture_path));
        PFL_REQUIRE(raw.unrecognized_packet_count() == 1U);
        PFL_REQUIRE(raw.list_flows().size() == 1U);
        PFL_EXPECT(raw.summary().packet_count == 1U);
        PFL_EXPECT(raw.state().packet_statistics.total_packet_count == 2U);
        raw_summary = raw.protocol_path_summary(kIdentityTreeIpContextMode);
        PFL_REQUIRE(raw.save_index(index_path));
    }
    PFL_REQUIRE(std::filesystem::remove(capture_path));

    CaptureSession indexed {};
    PFL_REQUIRE(indexed.load_index(index_path));
    const auto indexed_summary = indexed.protocol_path_summary(kIdentityTreeIpContextMode);
    const auto check_summary = [&](const CaptureProtocolPathSummary& summary) {
        PFL_REQUIRE(summary.status == ProtocolPathStatisticsStatus::ok);
        PFL_EXPECT(summary.total_flow_count == 1U);
        PFL_EXPECT(summary.total_packet_count == 2U);
        PFL_REQUIRE(summary.total_original_byte_count > 0U);
        const auto* tcp = find_context_stats_row(summary, "EthernetII -> IPv4 -> TCP", "TCP");
        PFL_REQUIRE(tcp != nullptr);
        PFL_EXPECT(tcp->flow_count == 1U);
        PFL_EXPECT(tcp->packet_count == 1U);
        PFL_EXPECT(tcp->original_byte_count == summary.total_original_byte_count);
        PFL_EXPECT(tcp->flow_percent == 100.0);
        PFL_EXPECT(tcp->packet_percent == 50.0);
        PFL_EXPECT(tcp->original_byte_percent == 100.0);
        PFL_EXPECT(tcp->packet_count_text == "1 (50%)");
    };
    check_summary(raw_summary);
    check_summary(indexed_summary);
    PFL_EXPECT(session_detail::format_protocol_path_tree_text(indexed_summary) ==
        session_detail::format_protocol_path_tree_text(raw_summary));
}

void expect_protocol_path_statistics_projection_does_not_require_membership() {
    CaptureSession session {};
    PFL_REQUIRE(session.open_capture(fixture_path("parsing/vxlan/10_vxlan_same_inner_tuple_different_vni.pcap")));

    const auto connections = session_detail::list_connections(session.state());
    const auto display_statistics = session_detail::build_protocol_path_display_statistics(
        session.state(),
        connections
    );
    PFL_EXPECT(display_statistics.terminal_path_aggregates.size() == 2U);

    for (const auto mode : {
             ProtocolPathStatisticsMode::kind_overview,
             ProtocolPathStatisticsMode::identity_tree,
             ProtocolPathStatisticsMode::terminal_paths,
         }) {
        const auto runtime_summary = session.protocol_path_summary(mode);
        const auto projected_summary = session_detail::build_protocol_path_summary_from_display_statistics(
            session.state().protocol_path_registry,
            display_statistics,
            runtime_summary.total_flow_count,
            runtime_summary.total_packet_count,
            runtime_summary.total_original_byte_count,
            mode
        );

        PFL_EXPECT(projected_summary.flow_index_pool.empty());
        PFL_EXPECT(projected_summary.node_membership_ranges.empty());
        expect_matching_protocol_path_summary_projection(runtime_summary, projected_summary);
    }
}

void expect_protocol_path_statistics_flow_membership_lookup() {
    CaptureSession session {};
    PFL_REQUIRE(session.open_capture(fixture_path("parsing/vxlan/10_vxlan_same_inner_tuple_different_vni.pcap")));

    const auto kind_summary = session.protocol_path_summary(ProtocolPathStatisticsMode::kind_overview);
    const auto identity_summary = session.protocol_path_summary(ProtocolPathStatisticsMode::identity_tree);
    const auto terminal_summary = session.protocol_path_summary(ProtocolPathStatisticsMode::terminal_paths);

    const auto* kind_row = find_protocol_path_stats_row(kind_summary, "EthernetII -> IPv4 -> UDP -> VXLAN");
    const auto* identity_prefix_row = find_protocol_path_stats_row(identity_summary, "EthernetII -> IPv4 -> UDP");
    const auto* identity_vni_100 = find_protocol_path_stats_row(identity_summary, "EthernetII -> IPv4 -> UDP -> VXLAN(vni=100)");
    const auto* identity_vni_200 = find_protocol_path_stats_row(identity_summary, "EthernetII -> IPv4 -> UDP -> VXLAN(vni=200)");
    const auto* terminal_vni_100 = find_protocol_path_stats_row(
        terminal_summary,
        "EthernetII -> IPv4 -> UDP -> VXLAN(vni=100) -> EthernetII -> IPv4 -> TCP"
    );

    PFL_REQUIRE(kind_row != nullptr);
    PFL_REQUIRE(identity_prefix_row != nullptr);
    PFL_REQUIRE(identity_vni_100 != nullptr);
    PFL_REQUIRE(identity_vni_200 != nullptr);
    PFL_REQUIRE(terminal_vni_100 != nullptr);

    const auto both_flows = std::vector<FlowIndex> {0U, 1U};
    const auto first_flow = std::vector<FlowIndex> {0U};
    const auto second_flow = std::vector<FlowIndex> {1U};
    PFL_EXPECT(session.protocol_path_summary_flow_indices(ProtocolPathStatisticsMode::kind_overview, kind_row->node_id)
        == both_flows);
    PFL_EXPECT(session.protocol_path_summary_flow_indices(ProtocolPathStatisticsMode::identity_tree, identity_prefix_row->node_id)
        == both_flows);
    PFL_EXPECT(session.protocol_path_summary_flow_indices(ProtocolPathStatisticsMode::identity_tree, identity_vni_100->node_id)
        == first_flow);
    PFL_EXPECT(session.protocol_path_summary_flow_indices(ProtocolPathStatisticsMode::identity_tree, identity_vni_200->node_id)
        == second_flow);
    PFL_EXPECT(session.protocol_path_summary_flow_indices(ProtocolPathStatisticsMode::terminal_paths, terminal_vni_100->node_id)
        == first_flow);
    PFL_EXPECT(session.protocol_path_summary_flow_indices(ProtocolPathStatisticsMode::terminal_paths, kind_row->node_id).empty());
    PFL_EXPECT(session.protocol_path_summary_flow_indices(
        ProtocolPathStatisticsMode::kind_overview,
        kInvalidProtocolPathStatisticsNodeId
    ).empty());
    PFL_EXPECT(session.protocol_path_summary_flow_indices(
        ProtocolPathStatisticsMode::kind_overview,
        std::numeric_limits<std::uint64_t>::max()
    ).empty());
}

void expect_frontend_protocol_path_statistics_are_loaded_by_mode() {
    FrontendSessionAdapter adapter {};
    PFL_REQUIRE(adapter.open_capture(fixture_path("parsing/vxlan/10_vxlan_same_inner_tuple_different_vni.pcap")).opened);

    const auto overview = adapter.get_overview();
    PFL_EXPECT(overview.protocol_path_statistics_default_mode == ProtocolPathStatisticsMode::kind_overview);
    PFL_EXPECT(!overview.protocol_path_presentations.empty());

    const auto kind_overview_rows = adapter.get_protocol_path_statistics(ProtocolPathStatisticsMode::kind_overview);
    const auto identity_tree_rows = adapter.get_protocol_path_statistics(ProtocolPathStatisticsMode::identity_tree);
    const auto terminal_path_rows = adapter.get_protocol_path_statistics(ProtocolPathStatisticsMode::terminal_paths);
    PFL_EXPECT(!kind_overview_rows.empty());
    PFL_EXPECT(!identity_tree_rows.empty());
    PFL_EXPECT(!terminal_path_rows.empty());

    const auto found = std::find_if(
        kind_overview_rows.begin(),
        kind_overview_rows.end(),
        [](const auto& row) {
            return row.path_text == "EthernetII -> IPv4 -> UDP -> VXLAN";
        }
    );
    PFL_REQUIRE(found != kind_overview_rows.end());
    PFL_EXPECT(found->node_id != kInvalidProtocolPathStatisticsNodeId);
    PFL_EXPECT(found->parent_node_id != kInvalidProtocolPathStatisticsNodeId);
    PFL_EXPECT(found->has_children);
    PFL_EXPECT(found->layer_text == "VXLAN");
    PFL_EXPECT(found->flow_count == 2U);
    PFL_EXPECT(found->packet_count == 2U);
    PFL_EXPECT(found->original_byte_count > 0U);
    PFL_EXPECT(found->original_byte_count_text.find('B') != std::string::npos);
    PFL_EXPECT(found->original_byte_count_text.find('%') != std::string::npos);

    const auto identity_found = std::find_if(
        identity_tree_rows.begin(),
        identity_tree_rows.end(),
        [](const auto& row) {
            return row.path_text == "EthernetII -> IPv4 -> UDP -> VXLAN(vni=100)";
        }
    );
    PFL_REQUIRE(identity_found != identity_tree_rows.end());
    PFL_EXPECT(identity_found->node_id != kInvalidProtocolPathStatisticsNodeId);
    PFL_EXPECT(identity_found->has_children);
    PFL_EXPECT(identity_found->layer_text == "VXLAN (VNI 100)");
    PFL_EXPECT(identity_found->flow_count_text.find('%') != std::string::npos);
    PFL_EXPECT(identity_found->original_byte_count_text.find('B') != std::string::npos);
    PFL_EXPECT(identity_found->original_byte_count_text.find('%') != std::string::npos);

    const auto terminal_found = std::find_if(
        terminal_path_rows.begin(),
        terminal_path_rows.end(),
        [](const auto& row) {
            return row.path_text == "EthernetII -> IPv4 -> UDP -> VXLAN(vni=100) -> EthernetII -> IPv4 -> TCP";
        }
    );
    PFL_REQUIRE(terminal_found != terminal_path_rows.end());
    PFL_EXPECT(terminal_found->parent_node_id == kInvalidProtocolPathStatisticsNodeId);
    PFL_EXPECT(!terminal_found->has_children);
    PFL_EXPECT(terminal_found->is_terminal);
    PFL_EXPECT(terminal_found->original_byte_count > 0U);
    PFL_EXPECT(terminal_found->original_byte_count_text.find('B') != std::string::npos);
}

void expect_storage_summary_counts_recognized_packets_and_protocol_paths() {
    CaptureSession session {};
    PFL_REQUIRE(session.open_capture(fixture_path("parsing/vxlan/10_vxlan_same_inner_tuple_different_vni.pcap")));

    const auto summary = session.storage_summary();
    PFL_EXPECT(summary.unrecognized_packets == 0U);
    PFL_EXPECT(summary.recognized_packets == session.summary().packet_count);
    PFL_EXPECT(summary.total_packets_seen == summary.recognized_packets + summary.unrecognized_packets);
    PFL_EXPECT(summary.connection_packet_refs == summary.recognized_packets);
    PFL_EXPECT(summary.flow_count == session.summary().flow_count);
    PFL_EXPECT(summary.ipv4_connection_count + summary.ipv6_connection_count == summary.flow_count);
    PFL_EXPECT(summary.unique_protocol_paths >= 2U);
    PFL_EXPECT(summary.protocol_path_layers_total >= summary.unique_protocol_paths);
    PFL_EXPECT(summary.protocol_path_max_depth > 0U);
    PFL_EXPECT(summary.sizeof_packet_ref == sizeof(PacketRef));
    PFL_EXPECT(summary.sizeof_unrecognized_packet_record == sizeof(UnrecognizedPacketRecord));
    PFL_EXPECT(summary.sizeof_layer_key == sizeof(LayerKey));
    PFL_EXPECT(summary.approx_connection_packet_ref_bytes == summary.connection_packet_refs * sizeof(PacketRef));
    PFL_EXPECT(summary.approx_protocol_path_layer_payload_bytes ==
        summary.protocol_path_layers_total * sizeof(LayerKey) * 2U);
}

void expect_gtpu_same_inner_tuple_different_teid_splits_into_two_flows() {
    CaptureSession session {};
    PFL_REQUIRE(session.open_capture(fixture_path("parsing/gtpu/21_gtpu_same_inner_tuple_different_teid.pcap")));
    PFL_EXPECT(session.list_flows().size() == 2U);

    const auto& state = session.state();
    const auto* first_packet = find_packet_ref(state, 0U);
    const auto* second_packet = find_packet_ref(state, 1U);
    PFL_REQUIRE(first_packet != nullptr);
    PFL_REQUIRE(second_packet != nullptr);
    PFL_EXPECT(require_packet_flow_protocol_path_id(state, 0U) != require_packet_flow_protocol_path_id(state, 1U));
    PFL_EXPECT(
        require_packet_protocol_path_text(state, 0U) ==
        "EthernetII -> IPv4 -> UDP -> GTP-U(teid=0x01020304) -> IPv4 -> TCP");
    PFL_EXPECT(
        require_packet_protocol_path_text(state, 1U) ==
        "EthernetII -> IPv4 -> UDP -> GTP-U(teid=0x11223344) -> IPv4 -> TCP");
}

void expect_mpls_same_inner_tuple_different_labels_splits_into_two_flows() {
    CaptureSession session {};
    PFL_REQUIRE(session.open_capture(fixture_path("parsing/mpls/23_mpls_same_inner_flow_different_labels.pcap")));
    PFL_EXPECT(session.list_flows().size() == 2U);

    const auto& state = session.state();
    const auto* first_packet = find_packet_ref(state, 0U);
    const auto* second_packet = find_packet_ref(state, 1U);
    PFL_REQUIRE(first_packet != nullptr);
    PFL_REQUIRE(second_packet != nullptr);
    PFL_EXPECT(require_packet_flow_protocol_path_id(state, 0U) != require_packet_flow_protocol_path_id(state, 1U));
    PFL_EXPECT(require_packet_protocol_path_text(state, 0U) == "EthernetII -> MPLS(label=1100) -> IPv4 -> TCP");
    PFL_EXPECT(require_packet_protocol_path_text(state, 1U) == "EthernetII -> MPLS(label=1200) -> IPv4 -> TCP");
}

void expect_same_path_reverse_tuple_with_asymmetric_carrier_splits_by_context() {
    CaptureSession session {};
    PFL_REQUIRE(session.open_capture(fixture_path("parsing/vxlan/11_vxlan_inner_ipv4_tcp_bidirectional.pcap")));
    const auto rows = session.list_flows();
    PFL_REQUIRE(rows.size() == 2U);
    PFL_EXPECT(rows[0].packet_count == 1U);
    PFL_EXPECT(rows[1].packet_count == 1U);
    PFL_EXPECT(flow_protocol_path_id(rows[0]) == flow_protocol_path_id(rows[1]));

    const auto& state = session.state();
    const auto* first_packet = find_packet_ref(state, 0U);
    const auto* second_packet = find_packet_ref(state, 1U);
    PFL_REQUIRE(first_packet != nullptr);
    PFL_REQUIRE(second_packet != nullptr);
    PFL_EXPECT(require_packet_flow_protocol_path_id(state, 0U) == require_packet_flow_protocol_path_id(state, 1U));
    PFL_EXPECT(
        require_packet_protocol_path_text(state, 0U) ==
        "EthernetII -> IPv4 -> UDP -> VXLAN(vni=100) -> EthernetII -> IPv4 -> TCP");
    PFL_EXPECT(
        require_packet_protocol_path_text(state, 1U) ==
        "EthernetII -> IPv4 -> UDP -> VXLAN(vni=100) -> EthernetII -> IPv4 -> TCP");

    CaptureSession agnostic_session {};
    PFL_REQUIRE(agnostic_session.open_capture(
        fixture_path("parsing/vxlan/11_vxlan_inner_ipv4_tcp_bidirectional.pcap"),
        non_terminal_ip_agnostic_import_options()));
    const auto agnostic_rows = agnostic_session.list_flows();
    PFL_REQUIRE(agnostic_rows.size() == 1U);
    PFL_EXPECT(agnostic_rows[0].packet_count == 2U);
}

void expect_vlan_and_mpls_flow_identity_normalization_helper_behaviors() {
    const ProtocolPath single_vlan_path {
        LayerKey::ethernet_ii(),
        LayerKey::vlan(100U),
        LayerKey::ipv4(),
        LayerKey::tcp(),
    };
    const ProtocolPath qinq_path {
        LayerKey::ethernet_ii(),
        LayerKey::vlan(100U),
        LayerKey::vlan(200U),
        LayerKey::ipv4(),
        LayerKey::udp(),
    };
    const ProtocolPath vid_zero_path {
        LayerKey::ethernet_ii(),
        LayerKey::vlan(0U),
        LayerKey::ipv4(),
        LayerKey::tcp(),
    };
    const ProtocolPath single_mpls_path {
        LayerKey::ethernet_ii(),
        LayerKey::mpls(1100U),
        LayerKey::ipv4(),
        LayerKey::tcp(),
    };
    const ProtocolPath stacked_mpls_path {
        LayerKey::ethernet_ii(),
        LayerKey::mpls(1100U),
        LayerKey::mpls(1200U),
        LayerKey::ipv4(),
        LayerKey::tcp(),
    };
    const ProtocolPath mixed_vlan_mpls_path {
        LayerKey::ethernet_ii(),
        LayerKey::vlan(300U),
        LayerKey::mpls(2100U),
        LayerKey::mpls(2200U),
        LayerKey::ipv4(),
        LayerKey::tcp(),
    };
    const ProtocolPath non_vlan_path {
        LayerKey::ethernet_ii(),
        LayerKey::ipv4(),
        LayerKey::tcp(),
    };
    const ProtocolPath mpls_pw_path {
        LayerKey::ethernet_ii(),
        LayerKey::mpls(24050U),
        LayerKey::mpls(16050U),
        LayerKey::mpls_pw(),
        LayerKey::ethernet_ii(),
        LayerKey::ipv4(),
        LayerKey::tcp(),
    };
    const ProtocolPath namespaced_path {
        LayerKey::ethernet_ii(),
        LayerKey::vlan(100U),
        LayerKey::mpls(1100U),
        LayerKey::vxlan(200U),
        LayerKey::geneve(300U),
        LayerKey::gtpu(0x01020304U),
        LayerKey::gre(0x11111111U),
        LayerKey::ipv4(),
        LayerKey::udp(),
    };
    const ProtocolPath ah_namespaced_path {
        LayerKey::ethernet_ii(),
        LayerKey::vlan(100U),
        LayerKey::mpls(1100U),
        LayerKey::ipv4(),
        LayerKey::ah(0x01020304U),
        LayerKey::tcp(),
    };
    const ProtocolPath esp_namespaced_path {
        LayerKey::ethernet_ii(),
        LayerKey::vlan(100U),
        LayerKey::mpls(1100U),
        LayerKey::ipv4(),
        LayerKey::esp(0x11121314U),
        LayerKey::udp(),
    };

    const AnalysisSettings vlan_and_mpls_agnostic_settings {
        .ignore_vlan_and_mpls_layers_when_grouping_flows = true,
    };

    PFL_EXPECT(!normalize_protocol_path_for_flow_identity(single_vlan_path.view(), {}).has_value());
    PFL_EXPECT(!normalize_protocol_path_for_flow_identity(single_mpls_path.view(), {}).has_value());
    PFL_EXPECT(!normalize_protocol_path_for_flow_identity(stacked_mpls_path.view(), {}).has_value());

    const auto normalized_single = normalize_protocol_path_for_flow_identity(
        single_vlan_path.view(),
        vlan_and_mpls_agnostic_settings);
    PFL_REQUIRE(normalized_single.has_value());
    PFL_EXPECT(format_protocol_path(*normalized_single) == "EthernetII -> IPv4 -> TCP");

    const auto normalized_qinq = normalize_protocol_path_for_flow_identity(
        qinq_path.view(),
        vlan_and_mpls_agnostic_settings);
    PFL_REQUIRE(normalized_qinq.has_value());
    PFL_EXPECT(format_protocol_path(*normalized_qinq) == "EthernetII -> IPv4 -> UDP");

    const auto normalized_vid_zero_disabled = normalize_protocol_path_for_flow_identity(vid_zero_path.view(), {});
    PFL_REQUIRE(normalized_vid_zero_disabled.has_value());
    PFL_EXPECT(format_protocol_path(*normalized_vid_zero_disabled) == "EthernetII -> IPv4 -> TCP");

    const auto normalized_vid_zero = normalize_protocol_path_for_flow_identity(
        vid_zero_path.view(),
        vlan_and_mpls_agnostic_settings);
    PFL_REQUIRE(normalized_vid_zero.has_value());
    PFL_EXPECT(format_protocol_path(*normalized_vid_zero) == "EthernetII -> IPv4 -> TCP");

    const auto normalized_single_mpls = normalize_protocol_path_for_flow_identity(
        single_mpls_path.view(),
        vlan_and_mpls_agnostic_settings);
    PFL_REQUIRE(normalized_single_mpls.has_value());
    PFL_EXPECT(format_protocol_path(*normalized_single_mpls) == "EthernetII -> IPv4 -> TCP");

    const auto normalized_stacked_mpls = normalize_protocol_path_for_flow_identity(
        stacked_mpls_path.view(),
        vlan_and_mpls_agnostic_settings);
    PFL_REQUIRE(normalized_stacked_mpls.has_value());
    PFL_EXPECT(format_protocol_path(*normalized_stacked_mpls) == "EthernetII -> IPv4 -> TCP");

    const auto normalized_mixed_vlan_mpls = normalize_protocol_path_for_flow_identity(
        mixed_vlan_mpls_path.view(),
        vlan_and_mpls_agnostic_settings);
    PFL_REQUIRE(normalized_mixed_vlan_mpls.has_value());
    PFL_EXPECT(format_protocol_path(*normalized_mixed_vlan_mpls) == "EthernetII -> IPv4 -> TCP");

    PFL_EXPECT(!normalize_protocol_path_for_flow_identity(non_vlan_path.view(), vlan_and_mpls_agnostic_settings).has_value());

    const auto normalized_namespaced = normalize_protocol_path_for_flow_identity(
        namespaced_path.view(),
        vlan_and_mpls_agnostic_settings);
    PFL_REQUIRE(normalized_namespaced.has_value());
    PFL_EXPECT(
        format_protocol_path(*normalized_namespaced) ==
        "EthernetII -> VXLAN(vni=200) -> Geneve(vni=300) -> GTP-U(teid=0x01020304) -> GRE(key=0x11111111) -> IPv4 -> UDP");
    PFL_EXPECT(std::none_of(
        normalized_namespaced->layers().begin(),
        normalized_namespaced->layers().end(),
        [](const LayerKey& layer) {
            return layer.kind == ProtocolLayerKind::vlan ||
                layer.kind == ProtocolLayerKind::mpls ||
                layer.identifier.kind == ProtocolLayerIdentifierKind::vlan_vid;
        }));
    PFL_EXPECT(normalized_namespaced->layers().front() == LayerKey::ethernet_ii());
    PFL_EXPECT(normalized_namespaced->layers().back() == LayerKey::udp());

    const auto normalized_ah_namespaced = normalize_protocol_path_for_flow_identity(
        ah_namespaced_path.view(),
        vlan_and_mpls_agnostic_settings);
    PFL_REQUIRE(normalized_ah_namespaced.has_value());
    PFL_EXPECT(format_protocol_path(*normalized_ah_namespaced) == "EthernetII -> IPv4 -> AH(spi=0x01020304) -> TCP");

    const auto normalized_esp_namespaced = normalize_protocol_path_for_flow_identity(
        esp_namespaced_path.view(),
        vlan_and_mpls_agnostic_settings);
    PFL_REQUIRE(normalized_esp_namespaced.has_value());
    PFL_EXPECT(format_protocol_path(*normalized_esp_namespaced) == "EthernetII -> IPv4 -> ESP(spi=0x11121314) -> UDP");

    const auto normalized_mpls_pw = normalize_protocol_path_for_flow_identity(
        mpls_pw_path.view(),
        vlan_and_mpls_agnostic_settings);
    PFL_REQUIRE(normalized_mpls_pw.has_value());
    PFL_EXPECT(
        format_protocol_path(*normalized_mpls_pw) ==
        "EthernetII -> MPLS PW -> EthernetII -> IPv4 -> TCP");
    PFL_EXPECT(format_protocol_path(*normalized_mpls_pw) != format_protocol_path(non_vlan_path));

    const auto normalized_vxlan_100 = normalize_protocol_path_for_flow_identity(
        ProtocolPath {
            LayerKey::ethernet_ii(),
            LayerKey::vlan(100U),
            LayerKey::mpls(1100U),
            LayerKey::vxlan(100U),
            LayerKey::ethernet_ii(),
            LayerKey::ipv4(),
            LayerKey::tcp(),
        }.view(),
        vlan_and_mpls_agnostic_settings);
    const auto normalized_vxlan_200 = normalize_protocol_path_for_flow_identity(
        ProtocolPath {
            LayerKey::ethernet_ii(),
            LayerKey::vlan(100U),
            LayerKey::mpls(1100U),
            LayerKey::vxlan(200U),
            LayerKey::ethernet_ii(),
            LayerKey::ipv4(),
            LayerKey::tcp(),
        }.view(),
        vlan_and_mpls_agnostic_settings);
    PFL_REQUIRE(normalized_vxlan_100.has_value());
    PFL_REQUIRE(normalized_vxlan_200.has_value());
    PFL_EXPECT(format_protocol_path(*normalized_vxlan_100) != format_protocol_path(*normalized_vxlan_200));

    const auto normalized_geneve_100 = normalize_protocol_path_for_flow_identity(
        ProtocolPath {
            LayerKey::ethernet_ii(),
            LayerKey::vlan(100U),
            LayerKey::mpls(1100U),
            LayerKey::geneve(100U),
            LayerKey::ipv4(),
            LayerKey::udp(),
        }.view(),
        vlan_and_mpls_agnostic_settings);
    const auto normalized_geneve_200 = normalize_protocol_path_for_flow_identity(
        ProtocolPath {
            LayerKey::ethernet_ii(),
            LayerKey::vlan(100U),
            LayerKey::mpls(1100U),
            LayerKey::geneve(200U),
            LayerKey::ipv4(),
            LayerKey::udp(),
        }.view(),
        vlan_and_mpls_agnostic_settings);
    PFL_REQUIRE(normalized_geneve_100.has_value());
    PFL_REQUIRE(normalized_geneve_200.has_value());
    PFL_EXPECT(format_protocol_path(*normalized_geneve_100) != format_protocol_path(*normalized_geneve_200));

    const auto normalized_gtpu_1 = normalize_protocol_path_for_flow_identity(
        ProtocolPath {
            LayerKey::ethernet_ii(),
            LayerKey::vlan(100U),
            LayerKey::mpls(1100U),
            LayerKey::ipv4(),
            LayerKey::udp(),
            LayerKey::gtpu(0x01020304U),
            LayerKey::ipv4(),
            LayerKey::tcp(),
        }.view(),
        vlan_and_mpls_agnostic_settings);
    const auto normalized_gtpu_2 = normalize_protocol_path_for_flow_identity(
        ProtocolPath {
            LayerKey::ethernet_ii(),
            LayerKey::vlan(100U),
            LayerKey::mpls(1100U),
            LayerKey::ipv4(),
            LayerKey::udp(),
            LayerKey::gtpu(0x11223344U),
            LayerKey::ipv4(),
            LayerKey::tcp(),
        }.view(),
        vlan_and_mpls_agnostic_settings);
    PFL_REQUIRE(normalized_gtpu_1.has_value());
    PFL_REQUIRE(normalized_gtpu_2.has_value());
    PFL_EXPECT(format_protocol_path(*normalized_gtpu_1) != format_protocol_path(*normalized_gtpu_2));

    const auto normalized_gre_1 = normalize_protocol_path_for_flow_identity(
        ProtocolPath {
            LayerKey::ethernet_ii(),
            LayerKey::vlan(100U),
            LayerKey::mpls(1100U),
            LayerKey::ipv4(),
            LayerKey::gre(0x11111111U),
            LayerKey::ipv4(),
            LayerKey::udp(),
        }.view(),
        vlan_and_mpls_agnostic_settings);
    const auto normalized_gre_2 = normalize_protocol_path_for_flow_identity(
        ProtocolPath {
            LayerKey::ethernet_ii(),
            LayerKey::vlan(100U),
            LayerKey::mpls(1100U),
            LayerKey::ipv4(),
            LayerKey::gre(0x22222222U),
            LayerKey::ipv4(),
            LayerKey::udp(),
        }.view(),
        vlan_and_mpls_agnostic_settings);
    PFL_REQUIRE(normalized_gre_1.has_value());
    PFL_REQUIRE(normalized_gre_2.has_value());
    PFL_EXPECT(format_protocol_path(*normalized_gre_1) != format_protocol_path(*normalized_gre_2));
}

void expect_gtpu_teid_flow_identity_normalization_helper_behaviors() {
    const ProtocolPath gtpu_path_a {
        LayerKey::ethernet_ii(),
        LayerKey::ipv4(),
        LayerKey::udp(),
        LayerKey::gtpu(0x01020304U),
        LayerKey::ipv4(),
        LayerKey::tcp(),
    };
    const ProtocolPath gtpu_path_b {
        LayerKey::ethernet_ii(),
        LayerKey::ipv4(),
        LayerKey::udp(),
        LayerKey::gtpu(0x11223344U),
        LayerKey::ipv4(),
        LayerKey::tcp(),
    };
    const ProtocolPath gtpu_without_identifier_path {
        LayerKey::ethernet_ii(),
        LayerKey::ipv4(),
        LayerKey::udp(),
        LayerKey::gtpu(),
        LayerKey::ipv4(),
        LayerKey::tcp(),
    };
    const ProtocolPath multi_gtpu_path {
        LayerKey::ethernet_ii(),
        LayerKey::ipv4(),
        LayerKey::udp(),
        LayerKey::gtpu(0x01020304U),
        LayerKey::ipv4(),
        LayerKey::udp(),
        LayerKey::gtpu(0x11223344U),
        LayerKey::ipv4(),
        LayerKey::tcp(),
    };
    const ProtocolPath plain_path {
        LayerKey::ethernet_ii(),
        LayerKey::ipv4(),
        LayerKey::tcp(),
    };
    const ProtocolPath gtpu_udp_path {
        LayerKey::ethernet_ii(),
        LayerKey::ipv4(),
        LayerKey::udp(),
        LayerKey::gtpu(0x01020304U),
        LayerKey::ipv4(),
        LayerKey::udp(),
    };
    const ProtocolPath gtpu_mpls_pw_path {
        LayerKey::ethernet_ii(),
        LayerKey::ipv4(),
        LayerKey::udp(),
        LayerKey::gtpu(0x01020304U),
        LayerKey::mpls_pw(),
        LayerKey::ethernet_ii(),
        LayerKey::ipv4(),
        LayerKey::tcp(),
    };
    const ProtocolPath namespaced_path {
        LayerKey::ethernet_ii(),
        LayerKey::vlan(405U),
        LayerKey::mpls(110U),
        LayerKey::mpls_pw(),
        LayerKey::ethernet_ii(),
        LayerKey::vlan(2369U),
        LayerKey::ipv4(),
        LayerKey::udp(),
        LayerKey::gtpu(0x02083DBEU),
        LayerKey::ipv4(),
        LayerKey::tcp(),
    };
    const ProtocolPath vxlan_100_path {
        LayerKey::ethernet_ii(),
        LayerKey::ipv4(),
        LayerKey::udp(),
        LayerKey::vxlan(100U),
        LayerKey::ethernet_ii(),
        LayerKey::ipv4(),
        LayerKey::tcp(),
    };
    const ProtocolPath vxlan_200_path {
        LayerKey::ethernet_ii(),
        LayerKey::ipv4(),
        LayerKey::udp(),
        LayerKey::vxlan(200U),
        LayerKey::ethernet_ii(),
        LayerKey::ipv4(),
        LayerKey::tcp(),
    };
    const ProtocolPath geneve_100_path {
        LayerKey::ethernet_ii(),
        LayerKey::ipv4(),
        LayerKey::udp(),
        LayerKey::geneve(100U),
        LayerKey::ipv4(),
        LayerKey::tcp(),
    };
    const ProtocolPath geneve_200_path {
        LayerKey::ethernet_ii(),
        LayerKey::ipv4(),
        LayerKey::udp(),
        LayerKey::geneve(200U),
        LayerKey::ipv4(),
        LayerKey::tcp(),
    };
    const ProtocolPath gre_1_path {
        LayerKey::ethernet_ii(),
        LayerKey::ipv4(),
        LayerKey::gre(0x11111111U),
        LayerKey::ipv4(),
        LayerKey::udp(),
    };
    const ProtocolPath gre_2_path {
        LayerKey::ethernet_ii(),
        LayerKey::ipv4(),
        LayerKey::gre(0x22222222U),
        LayerKey::ipv4(),
        LayerKey::udp(),
    };
    const ProtocolPath ah_1_path {
        LayerKey::ethernet_ii(),
        LayerKey::ipv4(),
        LayerKey::ah(0x01020304U),
        LayerKey::tcp(),
    };
    const ProtocolPath ah_2_path {
        LayerKey::ethernet_ii(),
        LayerKey::ipv4(),
        LayerKey::ah(0x05060708U),
        LayerKey::tcp(),
    };
    const ProtocolPath esp_1_path {
        LayerKey::ethernet_ii(),
        LayerKey::ipv4(),
        LayerKey::esp(0x01020304U),
        LayerKey::udp(),
    };
    const ProtocolPath esp_2_path {
        LayerKey::ethernet_ii(),
        LayerKey::ipv4(),
        LayerKey::esp(0x11121314U),
        LayerKey::udp(),
    };

    const AnalysisSettings gtpu_teid_agnostic_settings {
        .ignore_gtpu_teids_when_grouping_inner_flows = true,
    };
    const AnalysisSettings vlan_and_mpls_agnostic_settings {
        .ignore_vlan_and_mpls_layers_when_grouping_flows = true,
    };
    const AnalysisSettings combined_agnostic_settings {
        .ignore_vlan_and_mpls_layers_when_grouping_flows = true,
        .ignore_gtpu_teids_when_grouping_inner_flows = true,
    };

    PFL_EXPECT(!normalize_protocol_path_for_flow_identity(gtpu_path_a.view(), {}).has_value());

    const auto normalized_gtpu_a = normalize_protocol_path_for_flow_identity(gtpu_path_a.view(), gtpu_teid_agnostic_settings);
    const auto normalized_gtpu_b = normalize_protocol_path_for_flow_identity(gtpu_path_b.view(), gtpu_teid_agnostic_settings);
    PFL_REQUIRE(normalized_gtpu_a.has_value());
    PFL_REQUIRE(normalized_gtpu_b.has_value());
    PFL_EXPECT(format_protocol_path(*normalized_gtpu_a) == "EthernetII -> IPv4 -> UDP -> GTP-U -> IPv4 -> TCP");
    PFL_EXPECT(format_protocol_path(*normalized_gtpu_b) == "EthernetII -> IPv4 -> UDP -> GTP-U -> IPv4 -> TCP");
    PFL_EXPECT(normalized_gtpu_a->layers()[3] == LayerKey::gtpu());
    PFL_EXPECT(normalized_gtpu_b->layers()[3] == LayerKey::gtpu());

    PFL_EXPECT(!normalize_protocol_path_for_flow_identity(
        gtpu_without_identifier_path.view(),
        gtpu_teid_agnostic_settings
    ).has_value());

    const auto normalized_multi_gtpu = normalize_protocol_path_for_flow_identity(
        multi_gtpu_path.view(),
        gtpu_teid_agnostic_settings);
    PFL_REQUIRE(normalized_multi_gtpu.has_value());
    PFL_EXPECT(format_protocol_path(*normalized_multi_gtpu) ==
        "EthernetII -> IPv4 -> UDP -> GTP-U -> IPv4 -> UDP -> GTP-U -> IPv4 -> TCP");
    PFL_EXPECT(normalized_multi_gtpu->layers()[3] == LayerKey::gtpu());
    PFL_EXPECT(normalized_multi_gtpu->layers()[6] == LayerKey::gtpu());

    const auto normalized_gtpu_only = normalize_protocol_path_for_flow_identity(
        namespaced_path.view(),
        gtpu_teid_agnostic_settings);
    PFL_REQUIRE(normalized_gtpu_only.has_value());
    PFL_EXPECT(format_protocol_path(*normalized_gtpu_only) ==
        "EthernetII -> VLAN(vid=405) -> MPLS(label=110) -> MPLS PW -> EthernetII -> VLAN(vid=2369) -> IPv4 -> UDP -> GTP-U -> IPv4 -> TCP");

    const auto normalized_vlan_only = normalize_protocol_path_for_flow_identity(
        namespaced_path.view(),
        vlan_and_mpls_agnostic_settings);
    PFL_REQUIRE(normalized_vlan_only.has_value());
    PFL_EXPECT(format_protocol_path(*normalized_vlan_only) ==
        "EthernetII -> MPLS PW -> EthernetII -> IPv4 -> UDP -> GTP-U(teid=0x02083dbe) -> IPv4 -> TCP");

    const auto normalized_both = normalize_protocol_path_for_flow_identity(
        namespaced_path.view(),
        combined_agnostic_settings);
    PFL_REQUIRE(normalized_both.has_value());
    PFL_EXPECT(format_protocol_path(*normalized_both) ==
        "EthernetII -> MPLS PW -> EthernetII -> IPv4 -> UDP -> GTP-U -> IPv4 -> TCP");

    PFL_EXPECT(format_protocol_path(*normalized_gtpu_a) != format_protocol_path(plain_path));
    PFL_EXPECT(format_protocol_path(*normalized_both) != format_protocol_path(plain_path));
    PFL_EXPECT(format_protocol_path(*normalized_gtpu_a) != format_protocol_path(gtpu_udp_path));
    PFL_EXPECT(format_protocol_path(*normalized_gtpu_a) != format_protocol_path(gtpu_mpls_pw_path));

    PFL_EXPECT(!normalize_protocol_path_for_flow_identity(vxlan_100_path.view(), gtpu_teid_agnostic_settings).has_value());
    PFL_EXPECT(!normalize_protocol_path_for_flow_identity(vxlan_200_path.view(), gtpu_teid_agnostic_settings).has_value());
    PFL_EXPECT(format_protocol_path(vxlan_100_path) != format_protocol_path(vxlan_200_path));
    PFL_EXPECT(!normalize_protocol_path_for_flow_identity(geneve_100_path.view(), gtpu_teid_agnostic_settings).has_value());
    PFL_EXPECT(!normalize_protocol_path_for_flow_identity(geneve_200_path.view(), gtpu_teid_agnostic_settings).has_value());
    PFL_EXPECT(format_protocol_path(geneve_100_path) != format_protocol_path(geneve_200_path));
    PFL_EXPECT(!normalize_protocol_path_for_flow_identity(gre_1_path.view(), gtpu_teid_agnostic_settings).has_value());
    PFL_EXPECT(!normalize_protocol_path_for_flow_identity(gre_2_path.view(), gtpu_teid_agnostic_settings).has_value());
    PFL_EXPECT(format_protocol_path(gre_1_path) != format_protocol_path(gre_2_path));
    PFL_EXPECT(!normalize_protocol_path_for_flow_identity(ah_1_path.view(), gtpu_teid_agnostic_settings).has_value());
    PFL_EXPECT(!normalize_protocol_path_for_flow_identity(ah_2_path.view(), gtpu_teid_agnostic_settings).has_value());
    PFL_EXPECT(format_protocol_path(ah_1_path) != format_protocol_path(ah_2_path));
    PFL_EXPECT(!normalize_protocol_path_for_flow_identity(esp_1_path.view(), gtpu_teid_agnostic_settings).has_value());
    PFL_EXPECT(!normalize_protocol_path_for_flow_identity(esp_2_path.view(), gtpu_teid_agnostic_settings).has_value());
    PFL_EXPECT(format_protocol_path(esp_1_path) != format_protocol_path(esp_2_path));
}

void expect_ignore_gtpu_teids_merges_direction_specific_teid_fixture() {
    const auto capture_path = fixture_path("parsing/gtpu/35_gtpu_bidirectional_different_teids_same_inner_tcp.pcap");

    CaptureSession disabled_session {};
    PFL_REQUIRE(disabled_session.open_capture(capture_path));
    const auto disabled_rows = disabled_session.list_flows();
    PFL_REQUIRE(disabled_rows.size() == 2U);
    PFL_EXPECT(disabled_rows[0].packet_count == 1U);
    PFL_EXPECT(disabled_rows[1].packet_count == 1U);
    PFL_EXPECT(protocol_path_text_or_invalid(disabled_session.state(), disabled_rows[0].protocol_path_id).find("GTP-U(teid=") != std::string::npos);
    PFL_EXPECT(protocol_path_text_or_invalid(disabled_session.state(), disabled_rows[1].protocol_path_id).find("GTP-U(teid=") != std::string::npos);
    PFL_EXPECT(require_packet_flow_protocol_path_id(disabled_session.state(), 0U) !=
        require_packet_flow_protocol_path_id(disabled_session.state(), 1U));

    CaptureSession enabled_session {};
    PFL_REQUIRE(enabled_session.open_capture(capture_path, gtpu_teid_agnostic_import_options()));
    const auto enabled_rows = enabled_session.list_flows();
    PFL_REQUIRE(enabled_rows.size() == 1U);
    PFL_EXPECT(enabled_rows[0].packet_count == 2U);
    PFL_EXPECT(enabled_rows[0].endpoint_a == "10.10.0.1:40000");
    PFL_EXPECT(enabled_rows[0].endpoint_b == "10.10.0.2:443");
    PFL_EXPECT(protocol_path_text_or_invalid(enabled_session.state(), enabled_rows[0].protocol_path_id) ==
        "EthernetII -> IPv4 -> UDP -> GTP-U -> IPv4 -> TCP");

    const auto connections = enabled_session.state().ipv4_connections.list();
    PFL_REQUIRE(connections.size() == 1U);
    PFL_EXPECT(connections.front()->flow_a.packet_count == 1U);
    PFL_EXPECT(connections.front()->flow_b.packet_count == 1U);
    PFL_EXPECT(connections.front()->flow_a.packets.front().packet_index == 0U);
    PFL_EXPECT(connections.front()->flow_b.packets.front().packet_index == 1U);
    PFL_EXPECT(require_packet_flow_protocol_path_id(enabled_session.state(), 0U) ==
        require_packet_flow_protocol_path_id(enabled_session.state(), 1U));

    const auto first_details = enabled_session.read_packet_details(connections.front()->flow_a.packets.front());
    const auto second_details = enabled_session.read_packet_details(connections.front()->flow_b.packets.front());
    PFL_REQUIRE(first_details.has_value());
    PFL_REQUIRE(second_details.has_value());
    PFL_EXPECT(first_details->has_gtpu);
    PFL_EXPECT(second_details->has_gtpu);
    PFL_EXPECT(first_details->gtpu.teid == 0x01020311U);
    PFL_EXPECT(second_details->gtpu.teid == 0x02030412U);
}

void expect_ignore_gtpu_teids_intentionally_merges_same_direction_tuples() {
    CaptureSession disabled_session {};
    PFL_REQUIRE(disabled_session.open_capture(fixture_path("parsing/gtpu/21_gtpu_same_inner_tuple_different_teid.pcap")));
    PFL_EXPECT(disabled_session.list_flows().size() == 2U);

    CaptureSession enabled_session {};
    PFL_REQUIRE(enabled_session.open_capture(
        fixture_path("parsing/gtpu/21_gtpu_same_inner_tuple_different_teid.pcap"),
        gtpu_teid_agnostic_import_options()));
    const auto rows = enabled_session.list_flows();
    PFL_REQUIRE(rows.size() == 1U);
    PFL_EXPECT(rows[0].packet_count == 2U);
    PFL_EXPECT(protocol_path_text_or_invalid(enabled_session.state(), rows[0].protocol_path_id) ==
        "EthernetII -> IPv4 -> UDP -> GTP-U -> IPv4 -> TCP");
}

void expect_ignore_gtpu_teids_preserves_other_namespace_identity() {
    CaptureSession inner_tuple_session {};
    PFL_REQUIRE(inner_tuple_session.open_capture(
        fixture_path("parsing/gtpu/12_gtpu_same_outer_tuple_different_inner_flows.pcap"),
        gtpu_teid_agnostic_import_options()));
    PFL_EXPECT(inner_tuple_session.list_flows().size() == 2U);

    CaptureSession vxlan_session {};
    PFL_REQUIRE(vxlan_session.open_capture(
        fixture_path("parsing/vxlan/10_vxlan_same_inner_tuple_different_vni.pcap"),
        gtpu_teid_agnostic_import_options()));
    PFL_EXPECT(vxlan_session.list_flows().size() == 2U);

    CaptureSession geneve_session {};
    PFL_REQUIRE(geneve_session.open_capture(
        fixture_path("parsing/geneve/19_geneve_same_inner_tuple_different_vni.pcap"),
        gtpu_teid_agnostic_import_options()));
    PFL_EXPECT(geneve_session.list_flows().size() == 2U);

    CaptureSession gre_session {};
    PFL_REQUIRE(gre_session.open_capture(
        fixture_path("parsing/gre/21_gre_same_inner_tuple_different_keys.pcap"),
        gtpu_teid_agnostic_import_options()));
    PFL_EXPECT(gre_session.list_flows().size() == 2U);

    CaptureSession ah_session {};
    PFL_REQUIRE(ah_session.open_capture(
        fixture_path("parsing/ah/05_ipv4_ah_same_tuple_different_spi.pcap"),
        gtpu_teid_agnostic_import_options()));
    PFL_EXPECT(ah_session.list_flows().size() == 2U);

    CaptureSession esp_session {};
    PFL_REQUIRE(esp_session.open_capture(
        fixture_path("parsing/esp/03_ipv4_esp_same_hosts_different_spi.pcap"),
        gtpu_teid_agnostic_import_options()));
    PFL_EXPECT(esp_session.list_flows().size() == 2U);
}

void expect_gtpu_teid_agnostic_index_roundtrip_keeps_stored_grouping_without_reapply() {
    const auto capture_path = fixture_path("parsing/gtpu/35_gtpu_bidirectional_different_teids_same_inner_tcp.pcap");
    const auto merged_index_path = std::filesystem::temp_directory_path() / "pfl_gtpu_teid_grouping_merged.idx";
    const auto split_index_path = std::filesystem::temp_directory_path() / "pfl_gtpu_teid_grouping_split.idx";

    CaptureSession imported_gtpu_teid_agnostic {};
    PFL_REQUIRE(imported_gtpu_teid_agnostic.open_capture(capture_path, gtpu_teid_agnostic_import_options()));
    PFL_EXPECT(imported_gtpu_teid_agnostic.list_flows().size() == 1U);
    PFL_EXPECT(imported_gtpu_teid_agnostic.save_index(merged_index_path));

    CaptureSession loaded_gtpu_teid_agnostic {};
    loaded_gtpu_teid_agnostic.set_analysis_settings(AnalysisSettings {
        .ignore_gtpu_teids_when_grouping_inner_flows = false,
    });
    PFL_REQUIRE(loaded_gtpu_teid_agnostic.load_index(merged_index_path));
    PFL_EXPECT(kCaptureIndexVersion == 20U);
    PFL_EXPECT(loaded_gtpu_teid_agnostic.list_flows().size() == 1U);
    PFL_EXPECT(loaded_gtpu_teid_agnostic.flow_grouping_ignores_gtpu_teids());
    PFL_EXPECT(protocol_path_text_or_invalid(
        loaded_gtpu_teid_agnostic.state(),
        loaded_gtpu_teid_agnostic.list_flows().front().protocol_path_id) == "EthernetII -> IPv4 -> UDP -> GTP-U -> IPv4 -> TCP");

    CaptureSession imported_gtpu_teid_sensitive {};
    PFL_REQUIRE(imported_gtpu_teid_sensitive.open_capture(capture_path));
    PFL_EXPECT(imported_gtpu_teid_sensitive.list_flows().size() == 2U);
    PFL_EXPECT(imported_gtpu_teid_sensitive.save_index(split_index_path));

    CaptureSession loaded_gtpu_teid_sensitive {};
    loaded_gtpu_teid_sensitive.set_analysis_settings(AnalysisSettings {
        .ignore_gtpu_teids_when_grouping_inner_flows = true,
    });
    PFL_REQUIRE(loaded_gtpu_teid_sensitive.load_index(split_index_path));
    const auto loaded_rows = loaded_gtpu_teid_sensitive.list_flows();
    PFL_REQUIRE(loaded_rows.size() == 2U);
    PFL_EXPECT(!loaded_gtpu_teid_sensitive.flow_grouping_ignores_gtpu_teids());
    PFL_EXPECT(protocol_path_text_or_invalid(
        loaded_gtpu_teid_sensitive.state(),
        loaded_rows[0].protocol_path_id).find("GTP-U(teid=") != std::string::npos);
    PFL_EXPECT(protocol_path_text_or_invalid(
        loaded_gtpu_teid_sensitive.state(),
        loaded_rows[1].protocol_path_id).find("GTP-U(teid=") != std::string::npos);
}

void expect_ignore_vlan_and_mpls_layers_merges_bidirectional_vlan_asymmetry() {
    const auto capture_path = write_vlan_asymmetric_bidirectional_capture(
        "pfl_vlan_asymmetry_bidirectional.pcap",
        {{0x8100U, 100U}},
        {{0x8100U, 200U}}
    );

    CaptureSession disabled_session {};
    PFL_REQUIRE(disabled_session.open_capture(capture_path));
    const auto disabled_rows = disabled_session.list_flows();
    PFL_EXPECT(disabled_rows.size() == 2U);
    PFL_EXPECT(disabled_session.summary().packet_count == 2U);

    CaptureSession enabled_session {};
    PFL_REQUIRE(enabled_session.open_capture(capture_path, vlan_and_mpls_agnostic_import_options()));
    const auto enabled_rows = enabled_session.list_flows();
    PFL_REQUIRE(enabled_rows.size() == 1U);
    PFL_EXPECT(enabled_session.summary().packet_count == 2U);
    PFL_EXPECT(enabled_rows[0].packet_count == 2U);
    PFL_EXPECT(enabled_rows[0].endpoint_a == "10.0.0.1:50000");
    PFL_EXPECT(enabled_rows[0].endpoint_b == "10.0.0.2:443");

    const auto& state = enabled_session.state();
    const auto connections = state.ipv4_connections.list();
    PFL_REQUIRE(connections.size() == 1U);
    PFL_EXPECT(connections.front()->flow_a.packet_count == 1U);
    PFL_EXPECT(connections.front()->flow_b.packet_count == 1U);
    PFL_EXPECT(connections.front()->flow_a.packets.front().packet_index == 0U);
    PFL_EXPECT(connections.front()->flow_b.packets.front().packet_index == 1U);
    PFL_EXPECT(protocol_path_text_or_invalid(state, enabled_rows[0].protocol_path_id) == "EthernetII -> IPv4 -> TCP");

    const auto summary = enabled_session.protocol_path_summary(ProtocolPathStatisticsMode::identity_tree);
    PFL_EXPECT(std::none_of(summary.rows.begin(), summary.rows.end(), [](const auto& row) {
        return row.path_text.find("VLAN(") != std::string::npos;
    }));

    const auto details = enabled_session.read_packet_details(connections.front()->flow_a.packets.front());
    PFL_REQUIRE(details.has_value());
    PFL_EXPECT(details->has_vlan);
    PFL_REQUIRE(details->vlan_tags.size() == 1U);
    PFL_EXPECT(details->vlan_tags[0].tci == 100U);
}

void expect_ignore_vlan_and_mpls_layers_merges_tagged_and_untagged_paths() {
    const auto capture_path = write_vlan_asymmetric_bidirectional_capture(
        "pfl_vlan_tagged_untagged_bidirectional.pcap",
        {{0x8100U, 300U}},
        {}
    );

    CaptureSession disabled_session {};
    PFL_REQUIRE(disabled_session.open_capture(capture_path));
    PFL_EXPECT(disabled_session.list_flows().size() == 2U);

    CaptureSession enabled_session {};
    PFL_REQUIRE(enabled_session.open_capture(capture_path, vlan_and_mpls_agnostic_import_options()));
    const auto rows = enabled_session.list_flows();
    PFL_REQUIRE(rows.size() == 1U);
    PFL_EXPECT(protocol_path_text_or_invalid(enabled_session.state(), rows[0].protocol_path_id) == "EthernetII -> IPv4 -> TCP");
}

void expect_ignore_vlan_and_mpls_layers_merges_qinq_and_untagged_paths() {
    const auto capture_path = write_vlan_asymmetric_bidirectional_capture(
        "pfl_vlan_qinq_untagged_bidirectional.pcap",
        {{0x88A8U, 410U}, {0x8100U, 420U}},
        {}
    );

    CaptureSession disabled_session {};
    PFL_REQUIRE(disabled_session.open_capture(capture_path));
    PFL_EXPECT(disabled_session.list_flows().size() == 2U);

    CaptureSession enabled_session {};
    PFL_REQUIRE(enabled_session.open_capture(capture_path, vlan_and_mpls_agnostic_import_options()));
    const auto rows = enabled_session.list_flows();
    PFL_REQUIRE(rows.size() == 1U);
    PFL_EXPECT(protocol_path_text_or_invalid(enabled_session.state(), rows[0].protocol_path_id) == "EthernetII -> IPv4 -> TCP");

    const auto details = enabled_session.read_packet_details(
        enabled_session.state().ipv4_connections.list().front()->flow_a.packets.front());
    PFL_REQUIRE(details.has_value());
    PFL_REQUIRE(details->vlan_tags.size() == 2U);
    PFL_EXPECT(details->vlan_tags[0].tci == 410U);
    PFL_EXPECT(details->vlan_tags[1].tci == 420U);
}

void expect_ignore_vlan_and_mpls_layers_intentionally_merges_same_direction_tuples() {
    const auto capture_path = write_temp_pcap(
        "pfl_vlan_same_direction_merge.pcap",
        make_classic_pcap({
            {100, add_vlan_tags(
                make_ethernet_ipv4_tcp_packet(
                    ipv4(10, 0, 1, 1),
                    ipv4(10, 0, 1, 2),
                    51000,
                    443),
                {{0x8100U, 100U}})},
            {200, add_vlan_tags(
                make_ethernet_ipv4_tcp_packet(
                    ipv4(10, 0, 1, 1),
                    ipv4(10, 0, 1, 2),
                    51000,
                    443),
                {{0x8100U, 200U}})},
        })
    );

    CaptureSession disabled_session {};
    PFL_REQUIRE(disabled_session.open_capture(capture_path));
    PFL_EXPECT(disabled_session.list_flows().size() == 2U);

    CaptureSession enabled_session {};
    PFL_REQUIRE(enabled_session.open_capture(capture_path, vlan_and_mpls_agnostic_import_options()));
    const auto rows = enabled_session.list_flows();
    PFL_REQUIRE(rows.size() == 1U);
    PFL_EXPECT(rows[0].packet_count == 2U);
}

void expect_ignore_vlan_and_mpls_layers_preserves_other_namespace_identity() {
    CaptureSession mpls_session {};
    PFL_REQUIRE(mpls_session.open_capture(
        fixture_path("parsing/mpls/23_mpls_same_inner_flow_different_labels.pcap"),
        vlan_and_mpls_agnostic_import_options()));
    PFL_EXPECT(mpls_session.list_flows().size() == 1U);

    CaptureSession vxlan_session {};
    PFL_REQUIRE(vxlan_session.open_capture(
        fixture_path("parsing/vxlan/10_vxlan_same_inner_tuple_different_vni.pcap"),
        vlan_and_mpls_agnostic_import_options()));
    PFL_EXPECT(vxlan_session.list_flows().size() == 2U);

    CaptureSession geneve_session {};
    PFL_REQUIRE(geneve_session.open_capture(
        fixture_path("parsing/geneve/19_geneve_same_inner_tuple_different_vni.pcap"),
        vlan_and_mpls_agnostic_import_options()));
    PFL_EXPECT(geneve_session.list_flows().size() == 2U);

    CaptureSession gtpu_session {};
    PFL_REQUIRE(gtpu_session.open_capture(
        fixture_path("parsing/gtpu/21_gtpu_same_inner_tuple_different_teid.pcap"),
        vlan_and_mpls_agnostic_import_options()));
    PFL_EXPECT(gtpu_session.list_flows().size() == 2U);

    CaptureSession gre_session {};
    PFL_REQUIRE(gre_session.open_capture(
        fixture_path("parsing/gre/21_gre_same_inner_tuple_different_keys.pcap"),
        vlan_and_mpls_agnostic_import_options()));
    PFL_EXPECT(gre_session.list_flows().size() == 2U);
}

void expect_mpls_same_inner_tuple_different_labels_merge_only_when_enabled() {
    CaptureSession disabled_session {};
    PFL_REQUIRE(disabled_session.open_capture(fixture_path("parsing/mpls/23_mpls_same_inner_flow_different_labels.pcap")));
    PFL_EXPECT(disabled_session.list_flows().size() == 2U);

    CaptureSession enabled_session {};
    PFL_REQUIRE(enabled_session.open_capture(
        fixture_path("parsing/mpls/23_mpls_same_inner_flow_different_labels.pcap"),
        vlan_and_mpls_agnostic_import_options()));
    const auto enabled_rows = enabled_session.list_flows();
    PFL_REQUIRE(enabled_rows.size() == 1U);
    PFL_EXPECT(enabled_rows[0].packet_count == 2U);
    PFL_EXPECT(protocol_path_text_or_invalid(enabled_session.state(), enabled_rows[0].protocol_path_id) == "EthernetII -> IPv4 -> TCP");

    const auto& enabled_state = enabled_session.state();
    PFL_EXPECT(require_packet_flow_protocol_path_id(enabled_state, 0U) == require_packet_flow_protocol_path_id(enabled_state, 1U));
}

void expect_combined_setting_merges_asymmetric_mpls_plain_fixture() {
    CaptureSession disabled_session {};
    PFL_REQUIRE(disabled_session.open_capture(fixture_path("parsing/mpls/24_mpls_plain_bidirectional_same_inner_tcp.pcap")));
    PFL_EXPECT(disabled_session.list_flows().size() == 2U);

    CaptureSession enabled_session {};
    PFL_REQUIRE(enabled_session.open_capture(
        fixture_path("parsing/mpls/24_mpls_plain_bidirectional_same_inner_tcp.pcap"),
        vlan_and_mpls_agnostic_import_options()));
    const auto enabled_rows = enabled_session.list_flows();
    PFL_REQUIRE(enabled_rows.size() == 1U);
    PFL_EXPECT(enabled_rows[0].packet_count == 2U);
    PFL_EXPECT(enabled_rows[0].endpoint_a == "10.20.30.1:40000");
    PFL_EXPECT(enabled_rows[0].endpoint_b == "10.20.30.2:443");
    PFL_EXPECT(protocol_path_text_or_invalid(enabled_session.state(), enabled_rows[0].protocol_path_id) == "EthernetII -> IPv4 -> TCP");

    const auto& enabled_state = enabled_session.state();
    const auto connections = enabled_state.ipv4_connections.list();
    PFL_REQUIRE(connections.size() == 1U);
    PFL_EXPECT(connections.front()->flow_a.packet_count == 1U);
    PFL_EXPECT(connections.front()->flow_b.packet_count == 1U);
    PFL_EXPECT(connections.front()->flow_a.packets.front().packet_index == 0U);
    PFL_EXPECT(connections.front()->flow_b.packets.front().packet_index == 1U);
    PFL_EXPECT(require_packet_flow_protocol_path_id(enabled_state, 0U) == require_packet_flow_protocol_path_id(enabled_state, 1U));

    const auto first_details = enabled_session.read_packet_details(connections.front()->flow_a.packets.front());
    const auto second_details = enabled_session.read_packet_details(connections.front()->flow_b.packets.front());
    PFL_REQUIRE(first_details.has_value());
    PFL_REQUIRE(second_details.has_value());
    PFL_EXPECT(first_details->has_mpls);
    PFL_EXPECT(first_details->mpls_labels.size() == 1U);
    PFL_EXPECT(!first_details->has_vlan);
    PFL_EXPECT(!second_details->has_mpls);
    PFL_EXPECT(!second_details->has_vlan);
}

void expect_combined_setting_merges_vlan_and_stacked_mpls_fixture() {
    CaptureSession disabled_session {};
    PFL_REQUIRE(disabled_session.open_capture(fixture_path("parsing/mpls/25_vlan_and_stacked_mpls_asymmetric_bidirectional_tcp.pcap")));
    PFL_EXPECT(disabled_session.list_flows().size() == 2U);

    CaptureSession enabled_session {};
    PFL_REQUIRE(enabled_session.open_capture(
        fixture_path("parsing/mpls/25_vlan_and_stacked_mpls_asymmetric_bidirectional_tcp.pcap"),
        vlan_and_mpls_agnostic_import_options()));
    const auto enabled_rows = enabled_session.list_flows();
    PFL_REQUIRE(enabled_rows.size() == 1U);
    PFL_EXPECT(enabled_rows[0].packet_count == 2U);
    PFL_EXPECT(enabled_rows[0].endpoint_a == "10.20.31.1:40001");
    PFL_EXPECT(enabled_rows[0].endpoint_b == "10.20.31.2:443");
    PFL_EXPECT(protocol_path_text_or_invalid(enabled_session.state(), enabled_rows[0].protocol_path_id) == "EthernetII -> IPv4 -> TCP");

    const auto& enabled_state = enabled_session.state();
    const auto connections = enabled_state.ipv4_connections.list();
    PFL_REQUIRE(connections.size() == 1U);
    PFL_REQUIRE(!connections.front()->flow_a.packets.empty());
    PFL_REQUIRE(!connections.front()->flow_b.packets.empty());
    const auto first_details = enabled_session.read_packet_details(connections.front()->flow_a.packets.front());
    const auto second_details = enabled_session.read_packet_details(connections.front()->flow_b.packets.front());
    PFL_REQUIRE(first_details.has_value());
    PFL_REQUIRE(second_details.has_value());
    PFL_EXPECT(first_details->has_vlan);
    PFL_EXPECT(first_details->vlan_tags.size() == 1U);
    PFL_EXPECT(first_details->has_mpls);
    PFL_EXPECT(first_details->mpls_labels.size() == 2U);
    PFL_EXPECT(second_details->has_vlan);
    PFL_EXPECT(second_details->vlan_tags.size() == 2U);
    PFL_EXPECT(!second_details->has_mpls);

    const auto summary = enabled_session.protocol_path_summary(ProtocolPathStatisticsMode::identity_tree);
    PFL_EXPECT(std::none_of(summary.rows.begin(), summary.rows.end(), [](const auto& row) {
        return row.path_text.find("VLAN(") != std::string::npos || row.path_text.find("MPLS(") != std::string::npos;
    }));
}

void expect_vlan_and_mpls_agnostic_index_roundtrip_keeps_stored_grouping_without_reapply() {
    const auto merge_capture_path = fixture_path("parsing/mpls/24_mpls_plain_bidirectional_same_inner_tcp.pcap");
    const auto split_capture_path = fixture_path("parsing/mpls/24_mpls_plain_bidirectional_same_inner_tcp.pcap");
    const auto merged_index_path = std::filesystem::temp_directory_path() / "pfl_vlan_mpls_grouping_merged.idx";
    const auto split_index_path = std::filesystem::temp_directory_path() / "pfl_vlan_mpls_grouping_split.idx";

    CaptureSession imported_vlan_and_mpls_agnostic {};
    PFL_REQUIRE(imported_vlan_and_mpls_agnostic.open_capture(merge_capture_path, vlan_and_mpls_agnostic_import_options()));
    PFL_EXPECT(imported_vlan_and_mpls_agnostic.list_flows().size() == 1U);
    PFL_EXPECT(imported_vlan_and_mpls_agnostic.save_index(merged_index_path));

    CaptureSession loaded_vlan_and_mpls_agnostic {};
    PFL_REQUIRE(loaded_vlan_and_mpls_agnostic.load_index(merged_index_path));
    PFL_EXPECT(kCaptureIndexVersion == 20U);
    PFL_EXPECT(loaded_vlan_and_mpls_agnostic.list_flows().size() == 1U);
    PFL_EXPECT(loaded_vlan_and_mpls_agnostic.flow_grouping_ignores_vlan_and_mpls_layers());
    PFL_EXPECT(protocol_path_text_or_invalid(
        loaded_vlan_and_mpls_agnostic.state(),
        loaded_vlan_and_mpls_agnostic.list_flows().front().protocol_path_id) == "EthernetII -> IPv4 -> TCP");

    CaptureSession imported_vlan_and_mpls_sensitive {};
    PFL_REQUIRE(imported_vlan_and_mpls_sensitive.open_capture(split_capture_path));
    PFL_EXPECT(imported_vlan_and_mpls_sensitive.list_flows().size() == 2U);
    PFL_EXPECT(imported_vlan_and_mpls_sensitive.save_index(split_index_path));

    CaptureSession loaded_vlan_and_mpls_sensitive {};
    PFL_REQUIRE(loaded_vlan_and_mpls_sensitive.load_index(split_index_path));
    PFL_EXPECT(loaded_vlan_and_mpls_sensitive.list_flows().size() == 2U);
    PFL_EXPECT(!loaded_vlan_and_mpls_sensitive.flow_grouping_ignores_vlan_and_mpls_layers());
    PFL_EXPECT(protocol_path_text_or_invalid(
        loaded_vlan_and_mpls_sensitive.state(),
        loaded_vlan_and_mpls_sensitive.list_flows()[0].protocol_path_id).find("MPLS(") != std::string::npos ||
        protocol_path_text_or_invalid(
            loaded_vlan_and_mpls_sensitive.state(),
            loaded_vlan_and_mpls_sensitive.list_flows()[1].protocol_path_id).find("MPLS(") != std::string::npos);
}

void expect_tls_quic_constricted_fixtures_do_not_split_into_multiple_protocol_paths() {
    struct FixtureExpectation {
        std::filesystem::path relative_path {};
        std::uint64_t expected_packet_count {0};
    };

    const std::vector<FixtureExpectation> fixtures {
        {.relative_path = "parsing/tls/ipv4_tls_constricted_1.pcap", .expected_packet_count = 14U},
        {.relative_path = "parsing/tls/ipv6_tls_constricted_1.pcap", .expected_packet_count = 19U},
        {.relative_path = "parsing/tls/ipv6_tls_strong_constrict_1.pcap", .expected_packet_count = 19U},
        {.relative_path = "parsing/quic/quic_constricted_1.pcap", .expected_packet_count = 18U},
        {.relative_path = "parsing/quic/ipv6_quic_constricted_1.pcap", .expected_packet_count = 16U},
        {.relative_path = "parsing/quic/quic_initial_ack_decrypt_ok_1.pcap", .expected_packet_count = 8U},
        {.relative_path = "parsing/quic/quic_initial_ack_wrong_pkn_1.pcap", .expected_packet_count = 8U},
    };

    const auto fast_options = fast_import_options();

    for (const auto& fixture : fixtures) {
        CaptureSession session {};
        const auto full_path = fixture_path(fixture.relative_path);
        PFL_REQUIRE(session.open_capture(full_path, fast_options));

        const auto rows = session.list_flows();
        const auto diagnostics = format_fixture_flow_diagnostics(fixture.relative_path, session);
        if (rows.size() != 1U) {
            record_failure_message(diagnostics);
        }
        PFL_EXPECT(rows.size() == 1U);

        std::map<std::string, std::set<std::string>> tuple_path_ids {};
        std::map<std::string, std::set<std::string>> payloadless_tuple_path_ids {};
        std::map<std::string, std::set<std::string>> payloadbearing_tuple_path_ids {};
        bool saw_invalid_protocol_path_id = false;

        for (std::size_t flow_index = 0U; flow_index < rows.size(); ++flow_index) {
            const auto packets = session.flow_packets(flow_index);
            const auto packet_rows = session.list_flow_packets(flow_index);
            PFL_REQUIRE(packets.has_value());

            const auto& row = rows[flow_index];
            const auto tuple_text = row.endpoint_a + " <-> " + row.endpoint_b + " [" + row.protocol_text + "]";

            if (row.packet_count != fixture.expected_packet_count) {
                record_failure_message(diagnostics);
            }
            PFL_EXPECT(row.packet_count == fixture.expected_packet_count);
            if (packet_rows.size() != static_cast<std::size_t>(fixture.expected_packet_count)) {
                record_failure_message(diagnostics);
            }
            PFL_EXPECT(packet_rows.size() == static_cast<std::size_t>(fixture.expected_packet_count));
            if (!packet_rows.empty()) {
                PFL_EXPECT(packet_rows.front().row_number == 1U);
                PFL_EXPECT(packet_rows.back().row_number == fixture.expected_packet_count);
            }

            for (const auto& packet : *packets) {
                const auto packet_path_id = find_packet_flow_protocol_path_id(session.state(), packet.packet_index);
                if (!packet_path_id.has_value() || *packet_path_id == kInvalidProtocolPathId) {
                    saw_invalid_protocol_path_id = true;
                }

                const auto normalized_path_text =
                    normalized_protocol_path_text_for_flow_identity(session.state(), packet_path_id.value_or(kInvalidProtocolPathId));
                tuple_path_ids[tuple_text].insert(normalized_path_text);
                if (session_detail::derive_captured_transport_payload_length_from_headers(session, packet).value_or(0U) == 0U) {
                    payloadless_tuple_path_ids[tuple_text].insert(normalized_path_text);
                } else {
                    payloadbearing_tuple_path_ids[tuple_text].insert(normalized_path_text);
                }
            }
        }

        bool same_tuple_split_across_protocol_paths = false;
        bool payloadless_packets_use_distinct_protocol_paths = false;
        for (const auto& [tuple_text, path_ids] : tuple_path_ids) {
            if (path_ids.size() > 1U) {
                same_tuple_split_across_protocol_paths = true;
            }

            const auto payloadless = payloadless_tuple_path_ids.find(tuple_text);
            const auto payloadbearing = payloadbearing_tuple_path_ids.find(tuple_text);
            if (payloadless != payloadless_tuple_path_ids.end() &&
                payloadbearing != payloadbearing_tuple_path_ids.end() &&
                payloadless->second != payloadbearing->second) {
                payloadless_packets_use_distinct_protocol_paths = true;
            }
        }

        if (saw_invalid_protocol_path_id ||
            same_tuple_split_across_protocol_paths ||
            payloadless_packets_use_distinct_protocol_paths) {
            record_failure_message(diagnostics);
        }

        PFL_EXPECT(!saw_invalid_protocol_path_id);
        PFL_EXPECT(!same_tuple_split_across_protocol_paths);
        PFL_EXPECT(!payloadless_packets_use_distinct_protocol_paths);
    }
}

}  // namespace

void run_protocol_path_tests() {
    expect_compact_ipv6_address_formatting();
    expect_layer_key_equality();
    expect_protocol_path_ordered_equality();
    expect_identifier_differences();
    expect_registry_interning();
    expect_registry_view_interning();
    expect_formatting();
    expect_protocol_path_presentation_mapping();
    expect_flow_rows_expose_protocol_path_presentation();
    expect_frontend_flows_expose_protocol_path_presentation();
    expect_frontend_protocol_path_legend_exposure();
    expect_protocol_path_tree_text_formatter_core_contract();
    expect_protocol_path_tree_text_formatter_empty_state();
    expect_protocol_path_tree_text_formatter_preserves_identity_labels();
    expect_protocol_path_tree_text_formatter_terminal_paths_use_flat_rows();
    expect_protocol_path_tree_text_file_overwrite_policies();
    expect_frontend_protocol_path_tree_export_matches_shared_formatter();
    expect_builder_empty_state();
    expect_builder_push_order();
    expect_builder_identifier_layers();
    expect_builder_clear_and_reuse();
    expect_builder_capacity_and_overflow();
    expect_decode_attaches_direct_and_shim_protocol_paths();
    expect_decode_attaches_overlay_protocol_paths();
    expect_same_inner_tuple_different_vni_splits_into_two_flows();
    expect_protocol_path_statistics_direct_tcp_prefixes();
    expect_protocol_path_statistics_kind_overview_merge_vxlan_vnis();
    expect_protocol_path_statistics_identity_tree_distinguish_vxlan_vnis();
    expect_protocol_path_statistics_kind_overview_merge_gtpu_teids();
    expect_protocol_path_statistics_identity_tree_distinguish_gtpu_teids();
    expect_ip_context_tree_splits_outer_identity_without_changing_existing_modes();
    expect_ip_context_tree_maps_nested_levels_and_preserves_prefix_membership();
    expect_ip_context_tree_resolves_intermediate_and_descendant_membership_on_demand();
    expect_ip_context_tree_terminal_membership_exhausts_context();
    expect_ip_context_tree_maps_outer_ipv6_without_decorating_terminal_ipv4();
    expect_ip_context_tree_empty_context_remains_available();
    expect_ip_context_tree_rejects_incomplete_retained_context();
    expect_ip_context_tree_reports_ignored_import_metadata_raw_and_indexed();
    expect_protocol_path_statistics_preserve_nested_mpls_prefixes_in_kind_overview();
    expect_protocol_path_statistics_tree_metadata();
    expect_protocol_path_statistics_terminal_paths_only();
    expect_protocol_path_statistics_terminal_metadata_is_flat();
    expect_protocol_path_statistics_flow_membership_lookup();
    expect_protocol_path_statistics_survive_index_roundtrip();
    expect_ip_context_tree_raw_index_parity_without_source_attachment();
    expect_ip_context_tree_packet_percent_includes_unrecognized_packets();
    expect_protocol_path_statistics_projection_does_not_require_membership();
    expect_storage_summary_counts_recognized_packets_and_protocol_paths();
    expect_frontend_protocol_path_statistics_are_loaded_by_mode();
    expect_gtpu_same_inner_tuple_different_teid_splits_into_two_flows();
    expect_mpls_same_inner_tuple_different_labels_splits_into_two_flows();
    expect_same_path_reverse_tuple_with_asymmetric_carrier_splits_by_context();
    expect_vlan_and_mpls_flow_identity_normalization_helper_behaviors();
    expect_gtpu_teid_flow_identity_normalization_helper_behaviors();
    expect_ignore_vlan_and_mpls_layers_merges_bidirectional_vlan_asymmetry();
    expect_ignore_vlan_and_mpls_layers_merges_tagged_and_untagged_paths();
    expect_ignore_vlan_and_mpls_layers_merges_qinq_and_untagged_paths();
    expect_ignore_vlan_and_mpls_layers_intentionally_merges_same_direction_tuples();
    expect_ignore_gtpu_teids_merges_direction_specific_teid_fixture();
    expect_ignore_gtpu_teids_intentionally_merges_same_direction_tuples();
    expect_mpls_same_inner_tuple_different_labels_merge_only_when_enabled();
    expect_combined_setting_merges_asymmetric_mpls_plain_fixture();
    expect_combined_setting_merges_vlan_and_stacked_mpls_fixture();
    expect_ignore_vlan_and_mpls_layers_preserves_other_namespace_identity();
    expect_vlan_and_mpls_agnostic_index_roundtrip_keeps_stored_grouping_without_reapply();
    expect_ignore_gtpu_teids_preserves_other_namespace_identity();
    expect_gtpu_teid_agnostic_index_roundtrip_keeps_stored_grouping_without_reapply();
    expect_tls_quic_constricted_fixtures_do_not_split_into_multiple_protocol_paths();
    expect_terminal_control_protocols_do_not_appear_in_protocol_paths();
    expect_common_case_packets_resolve_to_owning_flow_protocol_path();
    expect_protocol_path_statistics_cover_new_shim_layers();
    expect_macsec_does_not_fabricate_flow_paths();
}

}  // namespace pfl::tests

