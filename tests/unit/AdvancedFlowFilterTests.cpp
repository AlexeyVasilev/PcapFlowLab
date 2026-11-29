#include <algorithm>
#include <array>
#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <iterator>
#include <limits>
#include <numeric>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "TestSupport.h"
#include "PcapTestUtils.h"
#include "app/frontend/FrontendSessionAdapter.h"
#include "app/session/AdvancedFlowFilter.h"
#include "app/session/AdvancedFlowFilterFormat.h"
#include "app/session/CaptureSession.h"

namespace pfl::tests {

namespace {

std::filesystem::path fixture_path(const std::filesystem::path& relative_path) {
    return std::filesystem::path(__FILE__).parent_path().parent_path() / "data" / relative_path;
}

std::vector<std::size_t> complement_indices(
    std::vector<std::size_t> candidate_indices,
    std::vector<std::size_t> matching_indices
) {
    std::sort(candidate_indices.begin(), candidate_indices.end());
    candidate_indices.erase(std::unique(candidate_indices.begin(), candidate_indices.end()), candidate_indices.end());
    std::sort(matching_indices.begin(), matching_indices.end());
    matching_indices.erase(std::unique(matching_indices.begin(), matching_indices.end()), matching_indices.end());

    std::vector<std::size_t> complement {};
    complement.reserve(candidate_indices.size());
    std::set_difference(
        candidate_indices.begin(),
        candidate_indices.end(),
        matching_indices.begin(),
        matching_indices.end(),
        std::back_inserter(complement)
    );
    return complement;
}

using session_detail::AdvancedFlowFilterCompileStatus;
using session_detail::AdvancedFlowFilterDocument;
using session_detail::AdvancedFlowFilterDocumentSectionStates;
using session_detail::AdvancedFlowFilterEndpointScope;
using session_detail::AdvancedFlowFilterDirectionality;
using session_detail::AdvancedFlowFilterEvaluationStatus;
using session_detail::AdvancedFlowFilterInclusiveRange;
using session_detail::AdvancedFlowFilterNonTerminalIpScope;
using session_detail::AdvancedFlowFilterTextFormatStatus;
using session_detail::AdvancedFlowFilterTextParseStatus;
using session_detail::AdvancedFlowFilterPortScope;
using session_detail::AdvancedFlowFilterProtocolPathMatchKind;
using session_detail::AdvancedFlowFilterProtocolPathPredicate;
using session_detail::AdvancedFlowFilterServicePredicate;
using session_detail::AdvancedFlowFilterServicePredicateKind;
using session_detail::AdvancedFlowFilterSpec;
using session_detail::AdvancedFlowFilterStringCaseSensitivity;
using session_detail::AdvancedFlowQueryStatus;
using session_detail::CompiledAdvancedFlowFilter;

struct FlowFilterFixture {
    CaptureSession session {};
    AnalysisSettings default_settings {};
    ProtocolPathId tcp_path_id {kInvalidProtocolPathId};
    ProtocolPathId udp_path_id {kInvalidProtocolPathId};
    ProtocolPathId ipv6_udp_path_id {kInvalidProtocolPathId};
    ProtocolPathId vxlan_tcp_path_id {kInvalidProtocolPathId};
    ProtocolPathId gtpu_tcp_path_id {kInvalidProtocolPathId};
};

enum class FixtureFlow {
    tls,
    vxlan_http,
    tcp_unknown_443,
    dns,
    udp_unknown_443,
    gtpu_tls,
    ipv6_udp,
    quic,
};

FlowKeyV4 reverse_flow_key(const FlowKeyV4& key) {
    return FlowKeyV4 {
        .src_addr = key.dst_addr,
        .dst_addr = key.src_addr,
        .src_port = key.dst_port,
        .dst_port = key.src_port,
        .protocol = key.protocol,
    };
}

ConnectionV4 make_ipv4_connection(
    const std::optional<FlowKeyV4>& flow_a_key,
    const std::optional<FlowKeyV4>& flow_b_key,
    const ProtocolPathId protocol_path_id,
    const std::uint64_t flow_a_packet_count,
    const std::uint64_t flow_b_packet_count,
    const std::uint64_t flow_a_original_bytes,
    const std::uint64_t flow_b_original_bytes,
    const std::uint64_t captured_bytes,
    const std::uint64_t first_timestamp_us,
    const std::uint64_t last_timestamp_us,
    const FlowProtocolHint protocol_hint,
    std::string service_hint,
    const std::uint64_t fragmented_packet_count,
    const std::uint64_t truncated_packet_count,
    const std::uint64_t tcp_syn_count,
    const std::uint64_t tcp_fin_count,
    const std::uint64_t tcp_rst_count,
    const std::uint32_t max_original_packet_length,
    const std::uint32_t max_captured_packet_length,
    const QuicVersionHint quic_version = QuicVersionHint::unknown,
    const TlsVersionHint tls_version = TlsVersionHint::unknown
) {
    PFL_REQUIRE(flow_a_key.has_value() || flow_b_key.has_value());

    ConnectionV4 connection {};
    connection.key = make_connection_key(flow_a_key.has_value() ? *flow_a_key : *flow_b_key);
    connection.key.protocol_path_id = protocol_path_id;
    connection.has_flow_a = flow_a_key.has_value();
    connection.has_flow_b = flow_b_key.has_value();
    if (flow_a_key.has_value()) {
        connection.flow_a.key = directional_endpoint_key(*flow_a_key);
        connection.flow_a.packet_count = flow_a_packet_count;
        connection.flow_a.total_bytes = flow_a_original_bytes;
    }
    if (flow_b_key.has_value()) {
        connection.flow_b.key = directional_endpoint_key(*flow_b_key);
        connection.flow_b.packet_count = flow_b_packet_count;
        connection.flow_b.total_bytes = flow_b_original_bytes;
    }
    connection.packet_count = flow_a_packet_count + flow_b_packet_count;
    connection.total_bytes = flow_a_original_bytes + flow_b_original_bytes;
    connection.has_fragmented_packets = fragmented_packet_count > 0U;
    connection.fragmented_packet_count = fragmented_packet_count;
    connection.protocol_hint = protocol_hint;
    connection.service_hint = std::move(service_hint);
    connection.quic_version = quic_version;
    connection.tls_version = tls_version;
    connection.aggregate_stats = ConnectionAggregateStats {
        .first_timestamp_us = first_timestamp_us,
        .last_timestamp_us = last_timestamp_us,
        .captured_bytes = captured_bytes,
        .truncated_packet_count = truncated_packet_count,
        .tcp_syn_count = tcp_syn_count,
        .tcp_fin_count = tcp_fin_count,
        .tcp_rst_count = tcp_rst_count,
        .max_original_packet_length = max_original_packet_length,
        .max_captured_packet_length = max_captured_packet_length,
    };
    return connection;
}

ConnectionV6 make_ipv6_connection(
    const FlowKeyV6& flow_a_key,
    const ProtocolPathId protocol_path_id,
    const std::uint64_t packet_count,
    const std::uint64_t total_bytes,
    const std::uint64_t captured_bytes,
    const FlowProtocolHint protocol_hint = FlowProtocolHint::unknown,
    std::string service_hint = {},
    const QuicVersionHint quic_version = QuicVersionHint::unknown,
    const TlsVersionHint tls_version = TlsVersionHint::unknown
) {
    ConnectionV6 connection {};
    connection.key = make_connection_key(flow_a_key);
    connection.key.protocol_path_id = protocol_path_id;
    connection.has_flow_a = true;
    connection.flow_a.key = directional_endpoint_key(flow_a_key);
    connection.flow_a.packet_count = packet_count;
    connection.flow_a.total_bytes = total_bytes;
    connection.packet_count = packet_count;
    connection.total_bytes = total_bytes;
    connection.protocol_hint = protocol_hint;
    connection.service_hint = std::move(service_hint);
    connection.quic_version = quic_version;
    connection.tls_version = tls_version;
    connection.aggregate_stats.captured_bytes = captured_bytes;
    connection.aggregate_stats.first_timestamp_us = 100U;
    connection.aggregate_stats.last_timestamp_us = 200U;
    connection.aggregate_stats.max_original_packet_length = 96U;
    connection.aggregate_stats.max_captured_packet_length = 96U;
    return connection;
}

FlowFilterFixture build_fixture() {
    FlowFilterFixture fixture {};
    auto& state = fixture.session.state();

    fixture.tcp_path_id = state.protocol_path_registry.intern(ProtocolPath {
        {LayerKey::ethernet_ii(), LayerKey::ipv4(), LayerKey::tcp()}
    });
    fixture.udp_path_id = state.protocol_path_registry.intern(ProtocolPath {
        {LayerKey::ethernet_ii(), LayerKey::ipv4(), LayerKey::udp()}
    });
    fixture.ipv6_udp_path_id = state.protocol_path_registry.intern(ProtocolPath {
        {LayerKey::ethernet_ii(), LayerKey::ipv6(), LayerKey::udp()}
    });
    fixture.vxlan_tcp_path_id = state.protocol_path_registry.intern(ProtocolPath {
        {LayerKey::ethernet_ii(), LayerKey::ipv4(), LayerKey::udp(), LayerKey::vxlan(100U), LayerKey::ethernet_ii(), LayerKey::ipv4(), LayerKey::tcp()}
    });
    fixture.gtpu_tcp_path_id = state.protocol_path_registry.intern(ProtocolPath {
        {LayerKey::ethernet_ii(), LayerKey::ipv4(), LayerKey::udp(), LayerKey::gtpu(0x12345678U), LayerKey::ipv4(), LayerKey::tcp()}
    });

    const FlowKeyV4 tls_flow_ab {
        .src_addr = ipv4(10, 0, 0, 10),
        .dst_addr = ipv4(10, 0, 0, 20),
        .src_port = 41000,
        .dst_port = 443,
        .protocol = ProtocolId::tcp,
    };
    state.ipv4_connections.get_or_create(make_connection_key(tls_flow_ab)) = make_ipv4_connection(
        tls_flow_ab,
        reverse_flow_key(tls_flow_ab),
        fixture.tcp_path_id,
        70U,
        50U,
        70000U,
        50000U,
        118000U,
        1000000U,
        6000000U,
        FlowProtocolHint::tls,
        "Alpha.Example",
        0U,
        0U,
        1U,
        1U,
        0U,
        1514U,
        1400U,
        QuicVersionHint::unknown,
        TlsVersionHint::tls13
    );

    const FlowKeyV4 vxlan_http_flow_ab {
        .src_addr = ipv4(10, 0, 0, 30),
        .dst_addr = ipv4(10, 0, 0, 40),
        .src_port = 41001,
        .dst_port = 80,
        .protocol = ProtocolId::tcp,
    };
    state.ipv4_connections.get_or_create(make_connection_key(vxlan_http_flow_ab)) = make_ipv4_connection(
        vxlan_http_flow_ab,
        std::nullopt,
        fixture.vxlan_tcp_path_id,
        20U,
        0U,
        20000U,
        0U,
        18000U,
        2000000U,
        4500000U,
        FlowProtocolHint::http,
        "nested.example",
        0U,
        0U,
        1U,
        0U,
        0U,
        1200U,
        1100U
    );

    const FlowKeyV4 tcp_unknown_443_flow_ab {
        .src_addr = ipv4(10, 0, 0, 50),
        .dst_addr = ipv4(10, 0, 0, 60),
        .src_port = 42000,
        .dst_port = 443,
        .protocol = ProtocolId::tcp,
    };
    state.ipv4_connections.get_or_create(make_connection_key(tcp_unknown_443_flow_ab)) = make_ipv4_connection(
        tcp_unknown_443_flow_ab,
        std::nullopt,
        fixture.tcp_path_id,
        60U,
        0U,
        6000U,
        0U,
        5900U,
        3000000U,
        4000000U,
        FlowProtocolHint::unknown,
        "",
        0U,
        0U,
        1U,
        0U,
        0U,
        256U,
        200U
    );

    const FlowKeyV4 dns_flow_ab {
        .src_addr = ipv4(10, 0, 0, 70),
        .dst_addr = ipv4(10, 0, 0, 71),
        .src_port = 53000,
        .dst_port = 53,
        .protocol = ProtocolId::udp,
    };
    state.ipv4_connections.get_or_create(make_connection_key(dns_flow_ab)) = make_ipv4_connection(
        dns_flow_ab,
        std::nullopt,
        fixture.udp_path_id,
        12U,
        0U,
        900U,
        0U,
        880U,
        4000000U,
        4200000U,
        FlowProtocolHint::dns,
        "beta.example",
        2U,
        1U,
        0U,
        0U,
        0U,
        200U,
        180U
    );

    const FlowKeyV4 udp_unknown_443_flow_ab {
        .src_addr = ipv4(10, 0, 0, 80),
        .dst_addr = ipv4(10, 0, 0, 81),
        .src_port = 55000,
        .dst_port = 443,
        .protocol = ProtocolId::udp,
    };
    state.ipv4_connections.get_or_create(make_connection_key(udp_unknown_443_flow_ab)) = make_ipv4_connection(
        udp_unknown_443_flow_ab,
        std::nullopt,
        fixture.udp_path_id,
        8U,
        0U,
        800U,
        0U,
        760U,
        4500000U,
        4550000U,
        FlowProtocolHint::unknown,
        "",
        0U,
        0U,
        0U,
        0U,
        1U,
        160U,
        150U
    );

    const FlowKeyV4 gtpu_flow_ab {
        .src_addr = ipv4(10, 0, 0, 90),
        .dst_addr = ipv4(10, 0, 0, 91),
        .src_port = 2152,
        .dst_port = 2152,
        .protocol = ProtocolId::tcp,
    };
    state.ipv4_connections.get_or_create(make_connection_key(gtpu_flow_ab)) = make_ipv4_connection(
        gtpu_flow_ab,
        std::nullopt,
        fixture.gtpu_tcp_path_id,
        6U,
        0U,
        700U,
        0U,
        640U,
        5000000U,
        5100000U,
        FlowProtocolHint::tls,
        "teid.example",
        0U,
        0U,
        0U,
        0U,
        0U,
        140U,
        128U,
        QuicVersionHint::unknown,
        TlsVersionHint::tls12
    );

    const FlowKeyV6 ipv6_udp_flow_ab {
        .src_addr = ipv6({0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x31}),
        .dst_addr = ipv6({0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x32}),
        .src_port = 54000,
        .dst_port = 54001,
        .protocol = ProtocolId::udp,
    };
    state.ipv6_connections.get_or_create(make_connection_key(ipv6_udp_flow_ab)) = make_ipv6_connection(
        ipv6_udp_flow_ab,
        fixture.ipv6_udp_path_id,
        4U,
        400U,
        350U
    );

    const FlowKeyV4 quic_flow_ab {
        .src_addr = ipv4(10, 0, 0, 92),
        .dst_addr = ipv4(10, 0, 0, 93),
        .src_port = 56000,
        .dst_port = 443,
        .protocol = ProtocolId::udp,
    };
    state.ipv4_connections.get_or_create(make_connection_key(quic_flow_ab)) = make_ipv4_connection(
        quic_flow_ab,
        std::nullopt,
        fixture.udp_path_id,
        7U,
        0U,
        770U,
        0U,
        720U,
        5200000U,
        5210000U,
        FlowProtocolHint::quic,
        "quic-v1.example",
        0U,
        0U,
        0U,
        0U,
        0U,
        150U,
        140U,
        QuicVersionHint::v1,
        TlsVersionHint::unknown
    );

    return fixture;
}

std::vector<session_detail::ListedConnectionRef> listed_connections_for_fixture(FlowFilterFixture& fixture) {
    return session_detail::list_connections(fixture.session.state());
}

FlowKeyV4 fixture_ipv4_flow_key(const FixtureFlow flow) {
    switch (flow) {
    case FixtureFlow::tls:
        return FlowKeyV4 {
            .src_addr = ipv4(10, 0, 0, 10),
            .dst_addr = ipv4(10, 0, 0, 20),
            .src_port = 41000,
            .dst_port = 443,
            .protocol = ProtocolId::tcp,
        };
    case FixtureFlow::vxlan_http:
        return FlowKeyV4 {
            .src_addr = ipv4(10, 0, 0, 30),
            .dst_addr = ipv4(10, 0, 0, 40),
            .src_port = 41001,
            .dst_port = 80,
            .protocol = ProtocolId::tcp,
        };
    case FixtureFlow::tcp_unknown_443:
        return FlowKeyV4 {
            .src_addr = ipv4(10, 0, 0, 50),
            .dst_addr = ipv4(10, 0, 0, 60),
            .src_port = 42000,
            .dst_port = 443,
            .protocol = ProtocolId::tcp,
        };
    case FixtureFlow::dns:
        return FlowKeyV4 {
            .src_addr = ipv4(10, 0, 0, 70),
            .dst_addr = ipv4(10, 0, 0, 71),
            .src_port = 53000,
            .dst_port = 53,
            .protocol = ProtocolId::udp,
        };
    case FixtureFlow::udp_unknown_443:
        return FlowKeyV4 {
            .src_addr = ipv4(10, 0, 0, 80),
            .dst_addr = ipv4(10, 0, 0, 81),
            .src_port = 55000,
            .dst_port = 443,
            .protocol = ProtocolId::udp,
        };
    case FixtureFlow::gtpu_tls:
        return FlowKeyV4 {
            .src_addr = ipv4(10, 0, 0, 90),
            .dst_addr = ipv4(10, 0, 0, 91),
            .src_port = 2152,
            .dst_port = 2152,
            .protocol = ProtocolId::tcp,
        };
    case FixtureFlow::quic:
        return FlowKeyV4 {
            .src_addr = ipv4(10, 0, 0, 92),
            .dst_addr = ipv4(10, 0, 0, 93),
            .src_port = 56000,
            .dst_port = 443,
            .protocol = ProtocolId::udp,
        };
    case FixtureFlow::ipv6_udp:
        break;
    }
    PFL_REQUIRE(false);
    return FlowKeyV4 {};
}

FlowKeyV6 fixture_ipv6_flow_key(const FixtureFlow flow) {
    PFL_REQUIRE(flow == FixtureFlow::ipv6_udp);
    return FlowKeyV6 {
        .src_addr = ipv6({0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x31}),
        .dst_addr = ipv6({0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x32}),
        .src_port = 54000,
        .dst_port = 54001,
        .protocol = ProtocolId::udp,
    };
}

std::size_t fixture_flow_index(
    std::span<const session_detail::ListedConnectionRef> connections,
    const FixtureFlow flow
) {
    for (std::size_t index = 0; index < connections.size(); ++index) {
        const auto& connection = connections[index];
        if (flow == FixtureFlow::ipv6_udp) {
            if (connection.family == FlowAddressFamily::ipv6 && connection.ipv6 != nullptr &&
                connection.ipv6->has_flow_a &&
                connection.ipv6->flow_a.key == directional_endpoint_key(fixture_ipv6_flow_key(flow))) {
                return index;
            }
            continue;
        }

        if (connection.family == FlowAddressFamily::ipv4 && connection.ipv4 != nullptr &&
            connection.ipv4->has_flow_a &&
            connection.ipv4->flow_a.key == directional_endpoint_key(fixture_ipv4_flow_key(flow))) {
            return index;
        }
    }

    PFL_REQUIRE(false);
    return connections.size();
}

std::vector<std::size_t> fixture_scope_indices(
    std::span<const session_detail::ListedConnectionRef> connections,
    std::initializer_list<FixtureFlow> flows
) {
    std::vector<std::size_t> indices {};
    indices.reserve(flows.size());
    for (const auto flow : flows) {
        indices.push_back(fixture_flow_index(connections, flow));
    }
    return indices;
}

std::vector<std::size_t> fixture_expected_indices(
    std::span<const session_detail::ListedConnectionRef> connections,
    std::initializer_list<FixtureFlow> flows
) {
    auto indices = fixture_scope_indices(connections, flows);
    std::sort(indices.begin(), indices.end());
    indices.erase(std::unique(indices.begin(), indices.end()), indices.end());
    return indices;
}

std::vector<std::size_t> all_fixture_indices(std::span<const session_detail::ListedConnectionRef> connections) {
    std::vector<std::size_t> indices(connections.size());
    std::iota(indices.begin(), indices.end(), 0U);
    return indices;
}

CompiledAdvancedFlowFilter require_compiled_filter(
    const AdvancedFlowFilterSpec& spec,
    const ProtocolPathRegistry& registry,
    const AnalysisSettings& settings
) {
    const auto compile_result = session_detail::compile_advanced_flow_filter(spec, registry, settings);
    PFL_REQUIRE(compile_result.status == AdvancedFlowFilterCompileStatus::ok);
    return compile_result.filter;
}

CompiledAdvancedFlowFilter require_compiled_filter(
    const AdvancedFlowFilterSpec& spec,
    const FlowFilterFixture& fixture,
    const AnalysisSettings& settings
) {
    return require_compiled_filter(spec, fixture.session.state().protocol_path_registry, settings);
}

std::vector<std::size_t> evaluate_matching_indices(
    std::span<const session_detail::ListedConnectionRef> connections,
    const CompiledAdvancedFlowFilter& filter
) {
    const auto result = session_detail::evaluate_advanced_flow_filter(connections, filter);
    PFL_REQUIRE(result.status == AdvancedFlowFilterEvaluationStatus::ok);
    return result.matching_flow_indices;
}

void expect_indices_equal(const std::vector<std::size_t>& actual, const std::vector<std::size_t>& expected) {
    PFL_EXPECT(actual == expected);
}

session_detail::AdvancedFlowFilterTextParseResult require_parse_success(const std::string_view text) {
    const auto result = session_detail::parse_advanced_flow_filter_text(text);
    PFL_REQUIRE(result.status == AdvancedFlowFilterTextParseStatus::ok);
    return result;
}

session_detail::AdvancedFlowFilterDocument make_default_document(const AdvancedFlowFilterSpec& spec) {
    session_detail::AdvancedFlowFilterDocument document {};
    document.configured_spec = spec;
    return document;
}

std::string require_format_success(const session_detail::AdvancedFlowFilterDocument& document) {
    const auto result = session_detail::format_advanced_flow_filter_text(document);
    PFL_REQUIRE(result.status == AdvancedFlowFilterTextFormatStatus::ok);
    return result.text;
}

std::filesystem::path write_temp_capture_file(
    const std::filesystem::path& file_name,
    const std::vector<std::uint8_t>& bytes
) {
    const auto path = std::filesystem::temp_directory_path() / file_name;
    std::ofstream stream {path, std::ios::binary | std::ios::trunc};
    PFL_REQUIRE(stream.is_open());
    stream.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    PFL_REQUIRE(stream.good());
    return path;
}

void expect_parse_status(
    const std::string_view text,
    const AdvancedFlowFilterTextParseStatus expected_status
) {
    const auto result = session_detail::parse_advanced_flow_filter_text(text);
    PFL_EXPECT(result.status == expected_status);
}

std::vector<std::size_t> evaluate_matching_indices_for_session(
    CaptureSession& session,
    const AdvancedFlowFilterSpec& spec
) {
    const auto result = session.query_advanced_flows(spec);
    PFL_REQUIRE(result.status == AdvancedFlowQueryStatus::ok);
    return result.ordered_flow_indices;
}

void expect_round_trip_stable(const AdvancedFlowFilterSpec& spec) {
    const auto document = make_default_document(spec);
    const auto first_text = require_format_success(document);
    const auto reparsed = require_parse_success(first_text);
    const auto second_text = require_format_success(reparsed.document);
    PFL_EXPECT(first_text == second_text);
    PFL_EXPECT(reparsed.document == document);
}

void run_port_bitmap_tests() {
    ScopedTestContext context {"advanced_flow_filter/port_bitmap"};

    {
        session_detail::AdvancedFlowFilterPortBitmap bitmap {};
        PFL_EXPECT(bitmap.active == false);
        PFL_EXPECT(bitmap.contains(0U) == false);
        PFL_EXPECT(bitmap.contains(443U) == false);
        PFL_EXPECT(bitmap.contains(65535U) == false);
    }

    {
        session_detail::AdvancedFlowFilterPortBitmap bitmap {};
        bitmap.set_range(443U, 443U);
        PFL_EXPECT(bitmap.active == true);
        PFL_EXPECT(bitmap.contains(442U) == false);
        PFL_EXPECT(bitmap.contains(443U) == true);
        PFL_EXPECT(bitmap.contains(444U) == false);
    }

    {
        session_detail::AdvancedFlowFilterPortBitmap bitmap {};
        bitmap.set_range(8000U, 9000U);
        PFL_EXPECT(bitmap.contains(7999U) == false);
        PFL_EXPECT(bitmap.contains(8000U) == true);
        PFL_EXPECT(bitmap.contains(8500U) == true);
        PFL_EXPECT(bitmap.contains(9000U) == true);
        PFL_EXPECT(bitmap.contains(9001U) == false);
    }

    {
        session_detail::AdvancedFlowFilterPortBitmap bitmap {};
        bitmap.set_range(53U, 53U);
        bitmap.set_range(443U, 445U);
        PFL_EXPECT(bitmap.contains(52U) == false);
        PFL_EXPECT(bitmap.contains(53U) == true);
        PFL_EXPECT(bitmap.contains(442U) == false);
        PFL_EXPECT(bitmap.contains(443U) == true);
        PFL_EXPECT(bitmap.contains(444U) == true);
        PFL_EXPECT(bitmap.contains(445U) == true);
        PFL_EXPECT(bitmap.contains(446U) == false);
    }

    {
        session_detail::AdvancedFlowFilterPortBitmap bitmap {};
        bitmap.set_range(0U, 65535U);
        PFL_EXPECT(bitmap.contains(0U) == true);
        PFL_EXPECT(bitmap.contains(1U) == true);
        PFL_EXPECT(bitmap.contains(32768U) == true);
        PFL_EXPECT(bitmap.contains(65535U) == true);
    }
}

void run_protocol_and_candidate_scope_tests() {
    ScopedTestContext context {"advanced_flow_filter/protocol_and_scope"};
    auto fixture = build_fixture();
    const auto connections = listed_connections_for_fixture(fixture);
    PFL_REQUIRE(connections.size() == 8U);

    {
        const AdvancedFlowFilterSpec spec {};
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(evaluate_matching_indices(connections, filter), all_fixture_indices(connections));
    }

    {
        const AdvancedFlowFilterSpec spec {};
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        const auto candidate_scope = fixture_scope_indices(
            connections,
            {FixtureFlow::udp_unknown_443, FixtureFlow::vxlan_http, FixtureFlow::udp_unknown_443, FixtureFlow::tls}
        );
        const auto result = session_detail::evaluate_advanced_flow_filter(
            connections,
            filter,
            std::span<const std::size_t>(candidate_scope)
        );
        PFL_REQUIRE(result.status == AdvancedFlowFilterEvaluationStatus::ok);
        expect_indices_equal(
            result.matching_flow_indices,
            fixture_expected_indices(connections, {FixtureFlow::tls, FixtureFlow::vxlan_http, FixtureFlow::udp_unknown_443})
        );
    }

    {
        const AdvancedFlowFilterSpec spec {};
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        const std::vector<std::size_t> candidate_scope {};
        const auto result = session_detail::evaluate_advanced_flow_filter(
            connections,
            filter,
            std::span<const std::size_t>(candidate_scope)
        );
        PFL_REQUIRE(result.status == AdvancedFlowFilterEvaluationStatus::ok);
        expect_indices_equal(result.matching_flow_indices, {});
    }

    {
        const AdvancedFlowFilterSpec spec {};
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        const std::vector<std::size_t> candidate_scope {0U, 99U};
        const auto result = session_detail::evaluate_advanced_flow_filter(
            connections,
            filter,
            std::span<const std::size_t>(candidate_scope)
        );
        PFL_EXPECT(result.status == AdvancedFlowFilterEvaluationStatus::invalid_candidate_index);
        PFL_EXPECT(result.invalid_candidate_index == 99U);
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.flow_protocol.include = {ProtocolId::udp};
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        const auto candidate_scope = fixture_scope_indices(connections, {FixtureFlow::quic});
        const auto result = session_detail::evaluate_advanced_flow_filter(
            connections,
            filter,
            std::span<const std::size_t>(candidate_scope)
        );
        PFL_REQUIRE(result.status == AdvancedFlowFilterEvaluationStatus::ok);
        expect_indices_equal(result.matching_flow_indices, fixture_expected_indices(connections, {FixtureFlow::quic}));
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.flow_protocol.include = {ProtocolId::udp};
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        const auto candidate_scope = fixture_scope_indices(
            connections,
            {FixtureFlow::ipv6_udp, FixtureFlow::dns, FixtureFlow::ipv6_udp, FixtureFlow::quic, FixtureFlow::udp_unknown_443}
        );
        const auto result = session_detail::evaluate_advanced_flow_filter(
            connections,
            filter,
            std::span<const std::size_t>(candidate_scope)
        );
        PFL_REQUIRE(result.status == AdvancedFlowFilterEvaluationStatus::ok);
        expect_indices_equal(
            result.matching_flow_indices,
            fixture_expected_indices(
                connections,
                {FixtureFlow::dns, FixtureFlow::udp_unknown_443, FixtureFlow::ipv6_udp, FixtureFlow::quic}
            )
        );
        expect_indices_equal(
            evaluate_matching_indices(connections, filter),
            fixture_expected_indices(
                connections,
                {FixtureFlow::dns, FixtureFlow::udp_unknown_443, FixtureFlow::ipv6_udp, FixtureFlow::quic}
            )
        );
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.flow_protocol.include = {ProtocolId::tcp};
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(
            evaluate_matching_indices(connections, filter),
            fixture_expected_indices(
                connections,
                {FixtureFlow::tls, FixtureFlow::vxlan_http, FixtureFlow::tcp_unknown_443, FixtureFlow::gtpu_tls}
            )
        );
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.flow_protocol.exclude = {ProtocolId::udp};
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(
            evaluate_matching_indices(connections, filter),
            fixture_expected_indices(
                connections,
                {FixtureFlow::tls, FixtureFlow::vxlan_http, FixtureFlow::tcp_unknown_443, FixtureFlow::gtpu_tls}
            )
        );
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.flow_protocol.include = {ProtocolId::tcp, ProtocolId::udp};
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(evaluate_matching_indices(connections, filter), all_fixture_indices(connections));
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.detected_protocol.include = {FlowProtocolHint::dns};
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(evaluate_matching_indices(connections, filter), fixture_expected_indices(connections, {FixtureFlow::dns}));
    }

    {
        const FlowKeyV4 mqtt_flow_ab {
            .src_addr = ipv4(10, 0, 1, 10),
            .dst_addr = ipv4(10, 0, 1, 20),
            .src_port = 57000,
            .dst_port = 1883,
            .protocol = ProtocolId::tcp,
        };
        auto mqtt_connection = make_ipv4_connection(
            mqtt_flow_ab,
            std::nullopt,
            fixture.tcp_path_id,
            3U,
            0U,
            300U,
            0U,
            280U,
            1000U,
            2000U,
            FlowProtocolHint::mqtt,
            "",
            0U,
            0U,
            0U,
            0U,
            0U,
            128U,
            120U
        );
        const FlowKeyV4 http_flow_ab {
            .src_addr = ipv4(10, 0, 1, 30),
            .dst_addr = ipv4(10, 0, 1, 40),
            .src_port = 57001,
            .dst_port = 80,
            .protocol = ProtocolId::tcp,
        };
        auto http_connection = make_ipv4_connection(
            http_flow_ab,
            std::nullopt,
            fixture.tcp_path_id,
            2U,
            0U,
            200U,
            0U,
            180U,
            1000U,
            2000U,
            FlowProtocolHint::http,
            "example.test",
            0U,
            0U,
            0U,
            0U,
            0U,
            128U,
            120U
        );
        const FlowKeyV4 amqp_flow_ab {
            .src_addr = ipv4(10, 0, 1, 50),
            .dst_addr = ipv4(10, 0, 1, 60),
            .src_port = 58000,
            .dst_port = 5672,
            .protocol = ProtocolId::tcp,
        };
        auto amqp_connection = make_ipv4_connection(
            amqp_flow_ab,
            std::nullopt,
            fixture.tcp_path_id,
            1U,
            0U,
            100U,
            0U,
            100U,
            1000U,
            2000U,
            FlowProtocolHint::amqp,
            "",
            0U,
            0U,
            0U,
            0U,
            0U,
            100U,
            100U
        );
        const FlowKeyV4 ntp_flow_ab {
            .src_addr = ipv4(10, 0, 1, 70),
            .dst_addr = ipv4(10, 0, 1, 80),
            .src_port = 59000,
            .dst_port = 123,
            .protocol = ProtocolId::udp,
        };
        auto ntp_connection = make_ipv4_connection(
            ntp_flow_ab,
            std::nullopt,
            fixture.udp_path_id,
            1U,
            0U,
            100U,
            0U,
            100U,
            1000U,
            2000U,
            FlowProtocolHint::ntp,
            "",
            0U,
            0U,
            0U,
            0U,
            0U,
            100U,
            100U
        );
        const std::vector<session_detail::ListedConnectionRef> mqtt_connections {
            {.family = FlowAddressFamily::ipv4, .ipv4 = &mqtt_connection},
            {.family = FlowAddressFamily::ipv4, .ipv4 = &http_connection},
            {.family = FlowAddressFamily::ipv4, .ipv4 = &amqp_connection},
            {.family = FlowAddressFamily::ipv4, .ipv4 = &ntp_connection},
        };

        AdvancedFlowFilterSpec spec {};
        spec.detected_protocol.include = {FlowProtocolHint::mqtt};
        auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(evaluate_matching_indices(mqtt_connections, filter), {0U});

        spec.detected_protocol.include.clear();
        spec.detected_protocol.exclude = {FlowProtocolHint::mqtt};
        filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(evaluate_matching_indices(mqtt_connections, filter), {1U, 2U, 3U});

        spec.detected_protocol.exclude.clear();
        spec.detected_protocol.include = {FlowProtocolHint::amqp};
        filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(evaluate_matching_indices(mqtt_connections, filter), {2U});

        spec.detected_protocol.include.clear();
        spec.detected_protocol.exclude = {FlowProtocolHint::amqp};
        filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(evaluate_matching_indices(mqtt_connections, filter), {0U, 1U, 3U});

        spec.detected_protocol.exclude.clear();
        spec.detected_protocol.include = {FlowProtocolHint::ntp};
        filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(evaluate_matching_indices(mqtt_connections, filter), {3U});

        spec.detected_protocol.include.clear();
        spec.detected_protocol.exclude = {FlowProtocolHint::ntp};
        filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(evaluate_matching_indices(mqtt_connections, filter), {0U, 1U, 2U});
    }
}

void run_protocol_path_tests() {
    ScopedTestContext context {"advanced_flow_filter/protocol_path"};
    auto fixture = build_fixture();
    const auto connections = listed_connections_for_fixture(fixture);

    {
        AdvancedFlowFilterSpec spec {};
        spec.protocol_path.include.push_back(AdvancedFlowFilterProtocolPathPredicate {
            .match_kind = AdvancedFlowFilterProtocolPathMatchKind::exact_path,
            .layers = {
                {.kind = ProtocolLayerKind::ethernet_ii},
                {.kind = ProtocolLayerKind::ipv4},
                {.kind = ProtocolLayerKind::udp},
            },
        });
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(
            evaluate_matching_indices(connections, filter),
            fixture_expected_indices(connections, {FixtureFlow::dns, FixtureFlow::udp_unknown_443, FixtureFlow::quic})
        );
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.protocol_path.include.push_back(AdvancedFlowFilterProtocolPathPredicate {
            .match_kind = AdvancedFlowFilterProtocolPathMatchKind::path_prefix,
            .layers = {
                {.kind = ProtocolLayerKind::ethernet_ii},
                {.kind = ProtocolLayerKind::ipv4},
                {.kind = ProtocolLayerKind::udp},
            },
        });
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(
            evaluate_matching_indices(connections, filter),
            fixture_expected_indices(
                connections,
                {FixtureFlow::vxlan_http, FixtureFlow::dns, FixtureFlow::udp_unknown_443, FixtureFlow::gtpu_tls, FixtureFlow::quic}
            )
        );
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.protocol_path.include.push_back(AdvancedFlowFilterProtocolPathPredicate {
            .match_kind = AdvancedFlowFilterProtocolPathMatchKind::contains_layer,
            .layers = {
                {.kind = ProtocolLayerKind::vxlan},
            },
        });
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(
            evaluate_matching_indices(connections, filter),
            fixture_expected_indices(connections, {FixtureFlow::vxlan_http})
        );
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.protocol_path.include.push_back(AdvancedFlowFilterProtocolPathPredicate {
            .match_kind = AdvancedFlowFilterProtocolPathMatchKind::contains_layer,
            .layers = {
                {.kind = ProtocolLayerKind::gtpu, .identifier = ProtocolLayerIdentifier {
                    .kind = ProtocolLayerIdentifierKind::gtpu_teid,
                    .value = 0x12345678U,
                }},
            },
        });
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(
            evaluate_matching_indices(connections, filter),
            fixture_expected_indices(connections, {FixtureFlow::gtpu_tls})
        );
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.protocol_path.include.push_back(AdvancedFlowFilterProtocolPathPredicate {
            .match_kind = AdvancedFlowFilterProtocolPathMatchKind::exact_path,
            .layers = {
                {.kind = ProtocolLayerKind::ethernet_ii},
                {.kind = ProtocolLayerKind::ipv4},
                {.kind = ProtocolLayerKind::udp},
                {.kind = ProtocolLayerKind::vxlan, .identifier = ProtocolLayerIdentifier {
                    .kind = ProtocolLayerIdentifierKind::vxlan_vni,
                    .value = 100U,
                }},
                {.kind = ProtocolLayerKind::ethernet_ii},
                {.kind = ProtocolLayerKind::ipv4},
                {.kind = ProtocolLayerKind::tcp},
            },
        });
        spec.protocol_path.include.push_back(AdvancedFlowFilterProtocolPathPredicate {
            .match_kind = AdvancedFlowFilterProtocolPathMatchKind::exact_path,
            .layers = {
                {.kind = ProtocolLayerKind::ethernet_ii},
                {.kind = ProtocolLayerKind::ipv4},
                {.kind = ProtocolLayerKind::udp},
            },
        });
        spec.protocol_path.exclude.push_back(AdvancedFlowFilterProtocolPathPredicate {
            .match_kind = AdvancedFlowFilterProtocolPathMatchKind::contains_layer,
            .layers = {
                {.kind = ProtocolLayerKind::vxlan},
            },
        });
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(
            evaluate_matching_indices(connections, filter),
            fixture_expected_indices(connections, {FixtureFlow::dns, FixtureFlow::udp_unknown_443, FixtureFlow::quic})
        );
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.protocol_path.include.push_back(AdvancedFlowFilterProtocolPathPredicate {
            .match_kind = AdvancedFlowFilterProtocolPathMatchKind::path_prefix,
            .layers = {
                {.kind = ProtocolLayerKind::ethernet_ii},
                {.kind = ProtocolLayerKind::ipv4},
                {.kind = ProtocolLayerKind::udp},
                {.kind = ProtocolLayerKind::vxlan, .identifier = ProtocolLayerIdentifier {
                    .kind = ProtocolLayerIdentifierKind::vxlan_vni,
                    .value = 100U,
                }},
                {.kind = ProtocolLayerKind::ethernet_ii},
                {.kind = ProtocolLayerKind::ipv4},
            },
        });
        spec.protocol_path.include.push_back(AdvancedFlowFilterProtocolPathPredicate {
            .match_kind = AdvancedFlowFilterProtocolPathMatchKind::contains_layer,
            .layers = {{
                .kind = ProtocolLayerKind::vxlan,
                .identifier = ProtocolLayerIdentifier {
                    .kind = ProtocolLayerIdentifierKind::vxlan_vni,
                    .value = 200U,
                },
            }},
        });
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(evaluate_matching_indices(connections, filter), {});
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.protocol_path.include.push_back(AdvancedFlowFilterProtocolPathPredicate {
            .match_kind = AdvancedFlowFilterProtocolPathMatchKind::path_prefix,
            .layers = {
                {.kind = ProtocolLayerKind::ethernet_ii},
                {.kind = ProtocolLayerKind::ipv4},
                {.kind = ProtocolLayerKind::udp},
                {.kind = ProtocolLayerKind::vxlan, .identifier = ProtocolLayerIdentifier {
                    .kind = ProtocolLayerIdentifierKind::vxlan_vni,
                    .value = 100U,
                }},
                {.kind = ProtocolLayerKind::ethernet_ii},
                {.kind = ProtocolLayerKind::ipv4},
            },
        });
        spec.protocol_path.include.push_back(AdvancedFlowFilterProtocolPathPredicate {
            .match_kind = AdvancedFlowFilterProtocolPathMatchKind::contains_layer,
            .layers = {{
                .kind = ProtocolLayerKind::vxlan,
                .identifier = ProtocolLayerIdentifier {
                    .kind = ProtocolLayerIdentifierKind::vxlan_vni,
                    .value = 100U,
                },
            }},
        });
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(
            evaluate_matching_indices(connections, filter),
            fixture_expected_indices(connections, {FixtureFlow::vxlan_http})
        );
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.protocol_path.include.push_back(AdvancedFlowFilterProtocolPathPredicate {
            .match_kind = AdvancedFlowFilterProtocolPathMatchKind::contains_layer,
            .layers = {
                {.kind = ProtocolLayerKind::unknown},
            },
        });
        const auto compile_result =
            session_detail::compile_advanced_flow_filter(spec, fixture.session.state().protocol_path_registry, fixture.default_settings);
        PFL_EXPECT(compile_result.status == AdvancedFlowFilterCompileStatus::invalid_protocol_path_predicate);
    }
}

void run_port_and_aggregate_tests() {
    ScopedTestContext context {"advanced_flow_filter/ports_and_aggregate"};
    auto fixture = build_fixture();
    const auto connections = listed_connections_for_fixture(fixture);

    {
        AdvancedFlowFilterSpec spec {};
        spec.ports.include = {
            {.scope = AdvancedFlowFilterPortScope::either_endpoint, .range = {.first = 443U, .last = 443U}},
        };
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(
            evaluate_matching_indices(connections, filter),
            fixture_expected_indices(
                connections,
                {FixtureFlow::tls, FixtureFlow::tcp_unknown_443, FixtureFlow::udp_unknown_443, FixtureFlow::quic}
            )
        );
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.ports.include = {
            {.scope = AdvancedFlowFilterPortScope::either_endpoint, .range = {.first = 52000U, .last = 55000U}},
        };
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(
            evaluate_matching_indices(connections, filter),
            fixture_expected_indices(connections, {FixtureFlow::dns, FixtureFlow::udp_unknown_443, FixtureFlow::ipv6_udp})
        );
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.ports.include = {
            {.scope = AdvancedFlowFilterPortScope::endpoint_a, .range = {.first = 53000U, .last = 53000U}},
        };
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(evaluate_matching_indices(connections, filter), fixture_expected_indices(connections, {FixtureFlow::dns}));
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.ports.include = {
            {.scope = AdvancedFlowFilterPortScope::endpoint_b, .range = {.first = 53U, .last = 53U}},
        };
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(evaluate_matching_indices(connections, filter), fixture_expected_indices(connections, {FixtureFlow::dns}));
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.ports.include = {
            {.scope = AdvancedFlowFilterPortScope::either_endpoint, .range = {.first = 1U, .last = 65535U}},
        };
        spec.ports.exclude = {
            {.scope = AdvancedFlowFilterPortScope::either_endpoint, .range = {.first = 1U, .last = 1023U}},
        };
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(
            evaluate_matching_indices(connections, filter),
            fixture_expected_indices(connections, {FixtureFlow::gtpu_tls, FixtureFlow::ipv6_udp})
        );
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.aggregate.packet_count = AdvancedFlowFilterInclusiveRange<std::uint64_t> {.min = 60U, .max = 120U};
        spec.aggregate.original_bytes = AdvancedFlowFilterInclusiveRange<std::uint64_t> {.min = 1000U, .max = 130000U};
        spec.aggregate.captured_bytes = AdvancedFlowFilterInclusiveRange<std::uint64_t> {.min = 5000U, .max = 120000U};
        spec.time.duration_us = AdvancedFlowFilterInclusiveRange<std::uint64_t> {.min = 900000U, .max = 6000000U};
        spec.aggregate.fragmented_packet_count = AdvancedFlowFilterInclusiveRange<std::uint64_t> {.min = 0U, .max = 0U};
        spec.aggregate.truncated_packet_count = AdvancedFlowFilterInclusiveRange<std::uint64_t> {.min = 0U, .max = 0U};
        spec.aggregate.tcp_syn_count = AdvancedFlowFilterInclusiveRange<std::uint64_t> {.min = 1U, .max = 1U};
        spec.aggregate.tcp_fin_count = AdvancedFlowFilterInclusiveRange<std::uint64_t> {.min = 0U, .max = 1U};
        spec.aggregate.tcp_rst_count = AdvancedFlowFilterInclusiveRange<std::uint64_t> {.min = 0U, .max = 0U};
        spec.aggregate.max_original_packet_length = AdvancedFlowFilterInclusiveRange<std::uint32_t> {.min = 200U, .max = 1600U};
        spec.aggregate.max_captured_packet_length = AdvancedFlowFilterInclusiveRange<std::uint32_t> {.min = 150U, .max = 1500U};
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(
            evaluate_matching_indices(connections, filter),
            fixture_expected_indices(connections, {FixtureFlow::tls, FixtureFlow::tcp_unknown_443})
        );
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.time.start_us = AdvancedFlowFilterInclusiveRange<std::uint64_t> {.min = 3000000U, .max = 4500000U};
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(
            evaluate_matching_indices(connections, filter),
            fixture_expected_indices(connections, {FixtureFlow::tcp_unknown_443, FixtureFlow::dns, FixtureFlow::udp_unknown_443})
        );
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.time.start_us = AdvancedFlowFilterInclusiveRange<std::uint64_t> {.min = 4500000U};
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(
            evaluate_matching_indices(connections, filter),
            fixture_expected_indices(connections, {FixtureFlow::udp_unknown_443, FixtureFlow::gtpu_tls, FixtureFlow::quic})
        );
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.time.start_us = AdvancedFlowFilterInclusiveRange<std::uint64_t> {.max = 2000000U};
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(
            evaluate_matching_indices(connections, filter),
            fixture_expected_indices(connections, {FixtureFlow::tls, FixtureFlow::vxlan_http, FixtureFlow::ipv6_udp})
        );
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.time.end_us = AdvancedFlowFilterInclusiveRange<std::uint64_t> {.min = 4500000U, .max = 5100000U};
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(
            evaluate_matching_indices(connections, filter),
            fixture_expected_indices(connections, {FixtureFlow::vxlan_http, FixtureFlow::udp_unknown_443, FixtureFlow::gtpu_tls})
        );
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.time.end_us = AdvancedFlowFilterInclusiveRange<std::uint64_t> {.min = 6000000U};
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(evaluate_matching_indices(connections, filter), fixture_expected_indices(connections, {FixtureFlow::tls}));
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.time.end_us = AdvancedFlowFilterInclusiveRange<std::uint64_t> {.max = 200000U};
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(
            evaluate_matching_indices(connections, filter),
            fixture_expected_indices(connections, {FixtureFlow::ipv6_udp})
        );
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.time.overlap_us = AdvancedFlowFilterInclusiveRange<std::uint64_t> {.min = 4550000U, .max = 5000000U};
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(
            evaluate_matching_indices(connections, filter),
            fixture_expected_indices(connections, {FixtureFlow::tls, FixtureFlow::udp_unknown_443, FixtureFlow::gtpu_tls})
        );
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.time.overlap_us = AdvancedFlowFilterInclusiveRange<std::uint64_t> {.min = 5100000U};
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(
            evaluate_matching_indices(connections, filter),
            fixture_expected_indices(connections, {FixtureFlow::tls, FixtureFlow::gtpu_tls, FixtureFlow::quic})
        );
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.time.overlap_us = AdvancedFlowFilterInclusiveRange<std::uint64_t> {.max = 2000000U};
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(
            evaluate_matching_indices(connections, filter),
            fixture_expected_indices(connections, {FixtureFlow::tls, FixtureFlow::vxlan_http, FixtureFlow::ipv6_udp})
        );
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.time.overlap_us = AdvancedFlowFilterInclusiveRange<std::uint64_t> {.min = 4500000U, .max = 4500000U};
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(
            evaluate_matching_indices(connections, filter),
            fixture_expected_indices(connections, {FixtureFlow::tls, FixtureFlow::vxlan_http, FixtureFlow::udp_unknown_443})
        );
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.aggregate.fragmented_packet_count = AdvancedFlowFilterInclusiveRange<std::uint64_t> {.min = 2U, .max = 2U};
        spec.aggregate.truncated_packet_count = AdvancedFlowFilterInclusiveRange<std::uint64_t> {.min = 1U, .max = 1U};
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(evaluate_matching_indices(connections, filter), fixture_expected_indices(connections, {FixtureFlow::dns}));
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.aggregate.packet_count = AdvancedFlowFilterInclusiveRange<std::uint64_t> {.min = 10U, .max = 9U};
        const auto compile_result =
            session_detail::compile_advanced_flow_filter(spec, fixture.session.state().protocol_path_registry, fixture.default_settings);
        PFL_EXPECT(compile_result.status == AdvancedFlowFilterCompileStatus::invalid_numeric_range);
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.time.start_us = AdvancedFlowFilterInclusiveRange<std::uint64_t> {.min = 4500001U, .max = 4500000U};
        const auto compile_result =
            session_detail::compile_advanced_flow_filter(spec, fixture.session.state().protocol_path_registry, fixture.default_settings);
        PFL_EXPECT(compile_result.status == AdvancedFlowFilterCompileStatus::invalid_numeric_range);
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.time.overlap_us = AdvancedFlowFilterInclusiveRange<std::uint64_t> {.min = 5000001U, .max = 5000000U};
        const auto compile_result =
            session_detail::compile_advanced_flow_filter(spec, fixture.session.state().protocol_path_registry, fixture.default_settings);
        PFL_EXPECT(compile_result.status == AdvancedFlowFilterCompileStatus::invalid_numeric_range);
    }
}

void run_directionality_and_service_tests() {
    ScopedTestContext context {"advanced_flow_filter/directionality_and_service"};
    auto fixture = build_fixture();
    const auto connections = listed_connections_for_fixture(fixture);

    {
        AdvancedFlowFilterSpec spec {};
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(evaluate_matching_indices(connections, filter), all_fixture_indices(connections));
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.directionality.include = {AdvancedFlowFilterDirectionality::bidirectional};
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(evaluate_matching_indices(connections, filter), fixture_expected_indices(connections, {FixtureFlow::tls}));
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.directionality.include = {AdvancedFlowFilterDirectionality::unidirectional};
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(
            evaluate_matching_indices(connections, filter),
            fixture_expected_indices(
                connections,
                {
                    FixtureFlow::vxlan_http,
                    FixtureFlow::tcp_unknown_443,
                    FixtureFlow::dns,
                    FixtureFlow::udp_unknown_443,
                    FixtureFlow::gtpu_tls,
                    FixtureFlow::ipv6_udp,
                    FixtureFlow::quic,
                }
            )
        );
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.directionality.exclude = {AdvancedFlowFilterDirectionality::bidirectional};
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(
            evaluate_matching_indices(connections, filter),
            fixture_expected_indices(
                connections,
                {
                    FixtureFlow::vxlan_http,
                    FixtureFlow::tcp_unknown_443,
                    FixtureFlow::dns,
                    FixtureFlow::udp_unknown_443,
                    FixtureFlow::gtpu_tls,
                    FixtureFlow::ipv6_udp,
                    FixtureFlow::quic,
                }
            )
        );
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.directionality.exclude = {AdvancedFlowFilterDirectionality::unidirectional};
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(evaluate_matching_indices(connections, filter), fixture_expected_indices(connections, {FixtureFlow::tls}));
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.directionality.include = {AdvancedFlowFilterDirectionality::unidirectional};
        spec.flow_protocol.include = {ProtocolId::udp};
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(
            evaluate_matching_indices(connections, filter),
            fixture_expected_indices(
                connections,
                {FixtureFlow::dns, FixtureFlow::udp_unknown_443, FixtureFlow::ipv6_udp, FixtureFlow::quic}
            )
        );
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.directionality.include = {static_cast<AdvancedFlowFilterDirectionality>(2)};
        const auto compile_result =
            session_detail::compile_advanced_flow_filter(spec, fixture.session.state().protocol_path_registry, fixture.default_settings);
        PFL_EXPECT(compile_result.status == AdvancedFlowFilterCompileStatus::invalid_directionality_predicate);
        PFL_REQUIRE(compile_result.issue.has_value());
        PFL_EXPECT(compile_result.issue->category == "directionality");
        PFL_EXPECT(compile_result.issue->predicate_index == 0U);
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.directionality.exclude = {static_cast<AdvancedFlowFilterDirectionality>(2)};
        const auto compile_result =
            session_detail::compile_advanced_flow_filter(spec, fixture.session.state().protocol_path_registry, fixture.default_settings);
        PFL_EXPECT(compile_result.status == AdvancedFlowFilterCompileStatus::invalid_directionality_predicate);
        PFL_REQUIRE(compile_result.issue.has_value());
        PFL_EXPECT(compile_result.issue->category == "directionality");
        PFL_EXPECT(compile_result.issue->predicate_index == 0U);
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.service.include = {
            {.kind = AdvancedFlowFilterServicePredicateKind::known},
        };
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(
            evaluate_matching_indices(connections, filter),
            fixture_expected_indices(
                connections,
                {FixtureFlow::tls, FixtureFlow::vxlan_http, FixtureFlow::dns, FixtureFlow::gtpu_tls, FixtureFlow::quic}
            )
        );
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.service.include = {
            {.kind = AdvancedFlowFilterServicePredicateKind::unknown},
        };
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(
            evaluate_matching_indices(connections, filter),
            fixture_expected_indices(
                connections,
                {FixtureFlow::tcp_unknown_443, FixtureFlow::udp_unknown_443, FixtureFlow::ipv6_udp}
            )
        );
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.service.include = {
            {.kind = AdvancedFlowFilterServicePredicateKind::unknown},
            {
                .kind = AdvancedFlowFilterServicePredicateKind::contains,
                .value = "youtube",
                .case_sensitivity = AdvancedFlowFilterStringCaseSensitivity::ascii_case_insensitive,
            },
        };
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(evaluate_matching_indices(connections, filter), {});
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.service.include = {
            {.kind = AdvancedFlowFilterServicePredicateKind::known},
            {
                .kind = AdvancedFlowFilterServicePredicateKind::contains,
                .value = "nested",
                .case_sensitivity = AdvancedFlowFilterStringCaseSensitivity::ascii_case_insensitive,
            },
        };
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(
            evaluate_matching_indices(connections, filter),
            fixture_expected_indices(connections, {FixtureFlow::vxlan_http})
        );
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.service.include = {
            {
                .kind = AdvancedFlowFilterServicePredicateKind::contains,
                .value = "ALPHA",
                .case_sensitivity = AdvancedFlowFilterStringCaseSensitivity::ascii_case_insensitive,
            },
            {
                .kind = AdvancedFlowFilterServicePredicateKind::contains,
                .value = "beta",
                .case_sensitivity = AdvancedFlowFilterStringCaseSensitivity::ascii_case_insensitive,
            },
        };
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(
            evaluate_matching_indices(connections, filter),
            fixture_expected_indices(connections, {FixtureFlow::tls, FixtureFlow::dns})
        );
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.service.include = {
            {.kind = AdvancedFlowFilterServicePredicateKind::known},
            {.kind = AdvancedFlowFilterServicePredicateKind::unknown},
            {
                .kind = AdvancedFlowFilterServicePredicateKind::contains,
                .value = "quic",
                .case_sensitivity = AdvancedFlowFilterStringCaseSensitivity::ascii_case_insensitive,
            },
        };
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(evaluate_matching_indices(connections, filter), fixture_expected_indices(connections, {FixtureFlow::quic}));
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.service.exclude = {
            {.kind = AdvancedFlowFilterServicePredicateKind::unknown},
            {
                .kind = AdvancedFlowFilterServicePredicateKind::contains,
                .value = "nested",
                .case_sensitivity = AdvancedFlowFilterStringCaseSensitivity::ascii_case_insensitive,
            },
        };
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(
            evaluate_matching_indices(connections, filter),
            fixture_expected_indices(connections, {FixtureFlow::tls, FixtureFlow::dns, FixtureFlow::gtpu_tls, FixtureFlow::quic})
        );
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.service.include = {
            {
                .kind = AdvancedFlowFilterServicePredicateKind::equals,
                .value = "alpha.example",
                .case_sensitivity = AdvancedFlowFilterStringCaseSensitivity::ascii_case_insensitive,
            },
            {
                .kind = AdvancedFlowFilterServicePredicateKind::starts_with,
                .value = "BETA",
                .case_sensitivity = AdvancedFlowFilterStringCaseSensitivity::ascii_case_insensitive,
            },
        };
        spec.service.exclude = {
            {
                .kind = AdvancedFlowFilterServicePredicateKind::contains,
                .value = "nested",
                .case_sensitivity = AdvancedFlowFilterStringCaseSensitivity::ascii_case_insensitive,
            },
        };
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(
            evaluate_matching_indices(connections, filter),
            fixture_expected_indices(connections, {FixtureFlow::tls, FixtureFlow::dns})
        );
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.service.include = {
            {
                .kind = AdvancedFlowFilterServicePredicateKind::contains,
                .value = "EXAMPLE",
                .case_sensitivity = AdvancedFlowFilterStringCaseSensitivity::ascii_case_insensitive,
            },
        };
        spec.flow_protocol.include = {ProtocolId::tcp};
        spec.ports.include = {
            {.scope = AdvancedFlowFilterPortScope::either_endpoint, .range = {.first = 443U, .last = 443U}},
        };
        spec.aggregate.packet_count = AdvancedFlowFilterInclusiveRange<std::uint64_t> {.min = 100U, .max = std::nullopt};
        spec.aggregate.fragmented_packet_count = AdvancedFlowFilterInclusiveRange<std::uint64_t> {.min = 0U, .max = 0U};
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(evaluate_matching_indices(connections, filter), fixture_expected_indices(connections, {FixtureFlow::tls}));
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.service.include = {
            {
                .kind = AdvancedFlowFilterServicePredicateKind::contains,
                .value = "",
            },
        };
        const auto compile_result =
            session_detail::compile_advanced_flow_filter(spec, fixture.session.state().protocol_path_registry, fixture.default_settings);
        PFL_EXPECT(compile_result.status == AdvancedFlowFilterCompileStatus::invalid_service_predicate);
    }
}

void run_directional_traffic_tests() {
    ScopedTestContext context {"advanced_flow_filter/directional_traffic"};
    auto fixture = build_fixture();
    const auto fixture_connections = listed_connections_for_fixture(fixture);

    {
        PFL_EXPECT(classify_direction_distribution(10U, 0U) == DirectionDistribution::mostly_a_to_b);
        PFL_EXPECT(classify_direction_distribution(10U, 5U) == DirectionDistribution::balanced);
        PFL_EXPECT(classify_direction_distribution(10U, 4U) == DirectionDistribution::mostly_a_to_b);
        PFL_EXPECT(classify_direction_distribution(5U, 10U) == DirectionDistribution::balanced);
        PFL_EXPECT(classify_direction_distribution(4U, 10U) == DirectionDistribution::mostly_b_to_a);
        PFL_EXPECT(classify_direction_distribution(0U, 10U) == DirectionDistribution::mostly_b_to_a);
        PFL_EXPECT(classify_direction_distribution(0U, 0U) == DirectionDistribution::balanced);
        PFL_EXPECT(classify_direction_distribution(20U, 10U) == DirectionDistribution::balanced);
        PFL_EXPECT(classify_direction_distribution(21U, 10U) == DirectionDistribution::mostly_a_to_b);
        PFL_EXPECT(classify_direction_distribution(10U, 20U) == DirectionDistribution::balanced);
        PFL_EXPECT(classify_direction_distribution(10U, 21U) == DirectionDistribution::mostly_b_to_a);

        constexpr auto large_smaller = (std::numeric_limits<std::uint64_t>::max)() / 2U + 10U;
        constexpr auto large_larger = (std::numeric_limits<std::uint64_t>::max)();
        PFL_EXPECT(classify_direction_distribution(large_larger, large_smaller) == DirectionDistribution::balanced);
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.aggregate.packet_distribution.include = {DirectionDistribution::balanced};
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(
            evaluate_matching_indices(fixture_connections, filter),
            fixture_expected_indices(fixture_connections, {FixtureFlow::tls})
        );
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.aggregate.packet_distribution.include = {DirectionDistribution::mostly_a_to_b};
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(
            evaluate_matching_indices(fixture_connections, filter),
            fixture_expected_indices(
                fixture_connections,
                {
                    FixtureFlow::vxlan_http,
                    FixtureFlow::tcp_unknown_443,
                    FixtureFlow::dns,
                    FixtureFlow::udp_unknown_443,
                    FixtureFlow::gtpu_tls,
                    FixtureFlow::ipv6_udp,
                    FixtureFlow::quic,
                }
            )
        );
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.aggregate.packet_distribution.exclude = {DirectionDistribution::mostly_a_to_b};
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(
            evaluate_matching_indices(fixture_connections, filter),
            fixture_expected_indices(fixture_connections, {FixtureFlow::tls})
        );
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.aggregate.a_to_b_packet_count = AdvancedFlowFilterInclusiveRange<std::uint64_t> {.min = 20U, .max = 20U};
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(
            evaluate_matching_indices(fixture_connections, filter),
            fixture_expected_indices(fixture_connections, {FixtureFlow::vxlan_http})
        );
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.aggregate.b_to_a_packet_count = AdvancedFlowFilterInclusiveRange<std::uint64_t> {.max = 0U};
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(
            evaluate_matching_indices(fixture_connections, filter),
            fixture_expected_indices(
                fixture_connections,
                {
                    FixtureFlow::vxlan_http,
                    FixtureFlow::tcp_unknown_443,
                    FixtureFlow::dns,
                    FixtureFlow::udp_unknown_443,
                    FixtureFlow::gtpu_tls,
                    FixtureFlow::ipv6_udp,
                    FixtureFlow::quic,
                }
            )
        );
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.aggregate.b_to_a_packet_count = AdvancedFlowFilterInclusiveRange<std::uint64_t> {.min = 50U, .max = 50U};
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(
            evaluate_matching_indices(fixture_connections, filter),
            fixture_expected_indices(fixture_connections, {FixtureFlow::tls})
        );
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.aggregate.a_to_b_original_bytes =
            AdvancedFlowFilterInclusiveRange<std::uint64_t> {.min = 700U, .max = 800U};
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(
            evaluate_matching_indices(fixture_connections, filter),
            fixture_expected_indices(
                fixture_connections,
                {FixtureFlow::udp_unknown_443, FixtureFlow::gtpu_tls, FixtureFlow::quic}
            )
        );
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.aggregate.a_to_b_packet_count = AdvancedFlowFilterInclusiveRange<std::uint64_t> {.min = 10U};
        spec.aggregate.b_to_a_packet_count = AdvancedFlowFilterInclusiveRange<std::uint64_t> {.max = 1U};
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(
            evaluate_matching_indices(fixture_connections, filter),
            fixture_expected_indices(fixture_connections, {FixtureFlow::vxlan_http, FixtureFlow::tcp_unknown_443, FixtureFlow::dns})
        );
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.aggregate.packet_distribution.include = {static_cast<DirectionDistribution>(3)};
        const auto compile_result =
            session_detail::compile_advanced_flow_filter(spec, fixture.session.state().protocol_path_registry, fixture.default_settings);
        PFL_EXPECT(compile_result.status == AdvancedFlowFilterCompileStatus::invalid_traffic_distribution_predicate);
        PFL_REQUIRE(compile_result.issue.has_value());
        PFL_EXPECT(compile_result.issue->category == "aggregate.packet_distribution.include");
        PFL_EXPECT(compile_result.issue->predicate_index == 0U);
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.aggregate.a_to_b_packet_count = AdvancedFlowFilterInclusiveRange<std::uint64_t> {.min = 10U, .max = 9U};
        const auto compile_result =
            session_detail::compile_advanced_flow_filter(spec, fixture.session.state().protocol_path_registry, fixture.default_settings);
        PFL_EXPECT(compile_result.status == AdvancedFlowFilterCompileStatus::invalid_numeric_range);
    }

    CaptureSession distribution_session {};
    {
        auto& state = distribution_session.state();
        const auto tcp_path_id = state.protocol_path_registry.intern(ProtocolPath {
            {LayerKey::ethernet_ii(), LayerKey::ipv4(), LayerKey::tcp()}
        });

        const FlowKeyV4 balanced_flow_ab {
            .src_addr = ipv4(192, 0, 2, 10),
            .dst_addr = ipv4(198, 51, 100, 10),
            .src_port = 41000,
            .dst_port = 443,
            .protocol = ProtocolId::tcp,
        };
        state.ipv4_connections.get_or_create(make_connection_key(balanced_flow_ab)) = make_ipv4_connection(
            balanced_flow_ab,
            reverse_flow_key(balanced_flow_ab),
            tcp_path_id,
            10U,
            10U,
            1000U,
            1000U,
            2000U,
            1000U,
            2000U,
            FlowProtocolHint::tls,
            "balanced.example",
            0U,
            0U,
            0U,
            0U,
            0U,
            200U,
            200U
        );

        const FlowKeyV4 balanced_packets_byte_skew_ab {
            .src_addr = ipv4(192, 0, 2, 11),
            .dst_addr = ipv4(198, 51, 100, 11),
            .src_port = 41001,
            .dst_port = 443,
            .protocol = ProtocolId::tcp,
        };
        state.ipv4_connections.get_or_create(make_connection_key(balanced_packets_byte_skew_ab)) = make_ipv4_connection(
            balanced_packets_byte_skew_ab,
            reverse_flow_key(balanced_packets_byte_skew_ab),
            tcp_path_id,
            10U,
            10U,
            1000U,
            10000U,
            11000U,
            3000U,
            4000U,
            FlowProtocolHint::tls,
            "byte-skew.example",
            0U,
            0U,
            0U,
            0U,
            0U,
            400U,
            400U
        );

        const FlowKeyV4 b_dominant_flow_ab {
            .src_addr = ipv4(192, 0, 2, 12),
            .dst_addr = ipv4(198, 51, 100, 12),
            .src_port = 41002,
            .dst_port = 443,
            .protocol = ProtocolId::tcp,
        };
        state.ipv4_connections.get_or_create(make_connection_key(b_dominant_flow_ab)) = make_ipv4_connection(
            b_dominant_flow_ab,
            reverse_flow_key(b_dominant_flow_ab),
            tcp_path_id,
            10U,
            21U,
            8192U,
            1048576U,
            1056768U,
            5000U,
            6000U,
            FlowProtocolHint::tls,
            "reverse-heavy.example",
            0U,
            0U,
            0U,
            0U,
            0U,
            600U,
            600U
        );
    }

    const auto distribution_connections = session_detail::list_connections(distribution_session.state());
    PFL_REQUIRE(distribution_connections.size() == 3U);
    const auto distribution_flow_index = [&](const FlowKeyV4& key) {
        for (std::size_t index = 0; index < distribution_connections.size(); ++index) {
            const auto& connection = distribution_connections[index];
            if (connection.family == FlowAddressFamily::ipv4 && connection.ipv4 != nullptr &&
                connection.ipv4->has_flow_a && connection.ipv4->flow_a.key == directional_endpoint_key(key)) {
                return index;
            }
        }

        PFL_REQUIRE(false);
        return distribution_connections.size();
    };
    const auto distribution_expected_indices = [&](std::initializer_list<FlowKeyV4> flows) {
        std::vector<std::size_t> indices {};
        indices.reserve(flows.size());
        for (const auto& flow : flows) {
            indices.push_back(distribution_flow_index(flow));
        }
        std::sort(indices.begin(), indices.end());
        indices.erase(std::unique(indices.begin(), indices.end()), indices.end());
        return indices;
    };
    const FlowKeyV4 balanced_flow_ab {
        .src_addr = ipv4(192, 0, 2, 10),
        .dst_addr = ipv4(198, 51, 100, 10),
        .src_port = 41000,
        .dst_port = 443,
        .protocol = ProtocolId::tcp,
    };
    const FlowKeyV4 balanced_packets_byte_skew_ab {
        .src_addr = ipv4(192, 0, 2, 11),
        .dst_addr = ipv4(198, 51, 100, 11),
        .src_port = 41001,
        .dst_port = 443,
        .protocol = ProtocolId::tcp,
    };
    const FlowKeyV4 b_dominant_flow_ab {
        .src_addr = ipv4(192, 0, 2, 12),
        .dst_addr = ipv4(198, 51, 100, 12),
        .src_port = 41002,
        .dst_port = 443,
        .protocol = ProtocolId::tcp,
    };

    {
        AdvancedFlowFilterSpec spec {};
        spec.aggregate.packet_distribution.include = {DirectionDistribution::mostly_b_to_a};
        const auto filter =
            require_compiled_filter(spec, distribution_session.state().protocol_path_registry, AnalysisSettings {});
        expect_indices_equal(
            evaluate_matching_indices(distribution_connections, filter),
            distribution_expected_indices({b_dominant_flow_ab})
        );
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.aggregate.packet_distribution.include = {DirectionDistribution::balanced};
        spec.aggregate.data_distribution.include = {DirectionDistribution::mostly_b_to_a};
        const auto filter =
            require_compiled_filter(spec, distribution_session.state().protocol_path_registry, AnalysisSettings {});
        expect_indices_equal(
            evaluate_matching_indices(distribution_connections, filter),
            distribution_expected_indices({balanced_packets_byte_skew_ab})
        );
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.aggregate.data_distribution.include = {DirectionDistribution::mostly_b_to_a};
        const auto filter =
            require_compiled_filter(spec, distribution_session.state().protocol_path_registry, AnalysisSettings {});
        expect_indices_equal(
            evaluate_matching_indices(distribution_connections, filter),
            distribution_expected_indices({balanced_packets_byte_skew_ab, b_dominant_flow_ab})
        );
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.aggregate.packet_distribution.include = {
            DirectionDistribution::balanced,
            DirectionDistribution::mostly_b_to_a,
        };
        const auto filter =
            require_compiled_filter(spec, distribution_session.state().protocol_path_registry, AnalysisSettings {});
        expect_indices_equal(
            evaluate_matching_indices(distribution_connections, filter),
            distribution_expected_indices({balanced_flow_ab, balanced_packets_byte_skew_ab, b_dominant_flow_ab})
        );
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.aggregate.a_to_b_original_bytes = AdvancedFlowFilterInclusiveRange<std::uint64_t> {.max = 10U * 1024U};
        spec.aggregate.b_to_a_original_bytes = AdvancedFlowFilterInclusiveRange<std::uint64_t> {.min = 1U * 1024U * 1024U};
        const auto filter =
            require_compiled_filter(spec, distribution_session.state().protocol_path_registry, AnalysisSettings {});
        expect_indices_equal(
            evaluate_matching_indices(distribution_connections, filter),
            distribution_expected_indices({b_dominant_flow_ab})
        );
    }
}

void run_address_family_tests() {
    ScopedTestContext context {"advanced_flow_filter/address_family"};
    auto fixture = build_fixture();
    const auto connections = listed_connections_for_fixture(fixture);

    {
        AdvancedFlowFilterSpec spec {};
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(evaluate_matching_indices(connections, filter), all_fixture_indices(connections));
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.address_family.include = {FlowAddressFamily::ipv4};
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(
            evaluate_matching_indices(connections, filter),
            fixture_expected_indices(
                connections,
                {
                    FixtureFlow::tls,
                    FixtureFlow::vxlan_http,
                    FixtureFlow::tcp_unknown_443,
                    FixtureFlow::dns,
                    FixtureFlow::udp_unknown_443,
                    FixtureFlow::gtpu_tls,
                    FixtureFlow::quic,
                }
            )
        );
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.address_family.include = {FlowAddressFamily::ipv6};
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(
            evaluate_matching_indices(connections, filter),
            fixture_expected_indices(connections, {FixtureFlow::ipv6_udp})
        );
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.address_family.include = {FlowAddressFamily::ipv4, FlowAddressFamily::ipv6};
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(evaluate_matching_indices(connections, filter), all_fixture_indices(connections));
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.address_family.exclude = {FlowAddressFamily::ipv6};
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(
            evaluate_matching_indices(connections, filter),
            fixture_expected_indices(
                connections,
                {
                    FixtureFlow::tls,
                    FixtureFlow::vxlan_http,
                    FixtureFlow::tcp_unknown_443,
                    FixtureFlow::dns,
                    FixtureFlow::udp_unknown_443,
                    FixtureFlow::gtpu_tls,
                    FixtureFlow::quic,
                }
            )
        );
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.address_family.exclude = {FlowAddressFamily::ipv4};
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(
            evaluate_matching_indices(connections, filter),
            fixture_expected_indices(connections, {FixtureFlow::ipv6_udp})
        );
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.address_family.include = {FlowAddressFamily::ipv4, FlowAddressFamily::ipv6};
        spec.address_family.exclude = {FlowAddressFamily::ipv6};
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(
            evaluate_matching_indices(connections, filter),
            fixture_expected_indices(
                connections,
                {
                    FixtureFlow::tls,
                    FixtureFlow::vxlan_http,
                    FixtureFlow::tcp_unknown_443,
                    FixtureFlow::dns,
                    FixtureFlow::udp_unknown_443,
                    FixtureFlow::gtpu_tls,
                    FixtureFlow::quic,
                }
            )
        );
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.address_family.include = {FlowAddressFamily::ipv4};
        spec.address_family.exclude = {FlowAddressFamily::ipv4};
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(evaluate_matching_indices(connections, filter), {});
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.address_family.include = {FlowAddressFamily::ipv4};
        spec.flow_protocol.include = {ProtocolId::udp};
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(
            evaluate_matching_indices(connections, filter),
            fixture_expected_indices(connections, {FixtureFlow::dns, FixtureFlow::udp_unknown_443, FixtureFlow::quic})
        );
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.address_family.include = {FlowAddressFamily::ipv4};
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        const auto candidate_scope = fixture_scope_indices(connections, {FixtureFlow::ipv6_udp, FixtureFlow::quic});
        const auto result = session_detail::evaluate_advanced_flow_filter(
            connections,
            filter,
            std::span<const std::size_t>(candidate_scope)
        );
        PFL_REQUIRE(result.status == AdvancedFlowFilterEvaluationStatus::ok);
        expect_indices_equal(result.matching_flow_indices, fixture_expected_indices(connections, {FixtureFlow::quic}));
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.address_family.include = {FlowAddressFamily::ipv4};
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        const auto candidate_scope = fixture_scope_indices(connections, {FixtureFlow::tls, FixtureFlow::ipv6_udp, FixtureFlow::quic});
        const auto scoped_result = session_detail::evaluate_advanced_flow_filter(
            connections,
            filter,
            std::span<const std::size_t>(candidate_scope)
        );
        PFL_REQUIRE(scoped_result.status == AdvancedFlowFilterEvaluationStatus::ok);
        expect_indices_equal(
            scoped_result.matching_flow_indices,
            fixture_expected_indices(connections, {FixtureFlow::tls, FixtureFlow::quic})
        );
        expect_indices_equal(
            evaluate_matching_indices(connections, filter),
            fixture_expected_indices(
                connections,
                {
                    FixtureFlow::tls,
                    FixtureFlow::vxlan_http,
                    FixtureFlow::tcp_unknown_443,
                    FixtureFlow::dns,
                    FixtureFlow::udp_unknown_443,
                    FixtureFlow::gtpu_tls,
                    FixtureFlow::quic,
                }
            )
        );
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.address_family.include = {static_cast<FlowAddressFamily>(255)};
        const auto compile_result =
            session_detail::compile_advanced_flow_filter(spec, fixture.session.state().protocol_path_registry, fixture.default_settings);
        PFL_EXPECT(compile_result.status == AdvancedFlowFilterCompileStatus::invalid_address_family_predicate);
        PFL_EXPECT(compile_result.issue.has_value());
        PFL_EXPECT(compile_result.issue->category == "address_family");
        PFL_EXPECT(compile_result.issue->predicate_index == 0U);
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.address_family.exclude = {static_cast<FlowAddressFamily>(255)};
        const auto compile_result =
            session_detail::compile_advanced_flow_filter(spec, fixture.session.state().protocol_path_registry, fixture.default_settings);
        PFL_EXPECT(compile_result.status == AdvancedFlowFilterCompileStatus::invalid_address_family_predicate);
        PFL_EXPECT(compile_result.issue.has_value());
        PFL_EXPECT(compile_result.issue->category == "address_family");
        PFL_EXPECT(compile_result.issue->predicate_index == 0U);
    }
}

void run_address_and_version_tests() {
    ScopedTestContext context {"advanced_flow_filter/address_and_version"};
    auto fixture = build_fixture();
    const auto connections = listed_connections_for_fixture(fixture);

    {
        AdvancedFlowFilterSpec spec {};
        spec.addresses.ipv4_include = {
            {
                .match_kind = session_detail::AdvancedFlowFilterAddressMatchKind::exact,
                .scope = AdvancedFlowFilterEndpointScope::endpoint_b,
                .value = ipv4(10, 0, 0, 20),
                .prefix_length = 32U,
            },
        };
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(evaluate_matching_indices(connections, filter), fixture_expected_indices(connections, {FixtureFlow::tls}));
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.addresses.ipv4_include = {
            {
                .match_kind = session_detail::AdvancedFlowFilterAddressMatchKind::cidr,
                .scope = AdvancedFlowFilterEndpointScope::either_endpoint,
                .value = ipv4(10, 0, 0, 0),
                .prefix_length = 26U,
            },
        };
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(
            evaluate_matching_indices(connections, filter),
            fixture_expected_indices(connections, {FixtureFlow::tls, FixtureFlow::vxlan_http, FixtureFlow::tcp_unknown_443})
        );
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.addresses.ipv4_include = {
            {
                .match_kind = session_detail::AdvancedFlowFilterAddressMatchKind::cidr,
                .scope = AdvancedFlowFilterEndpointScope::either_endpoint,
                .value = ipv4(10, 0, 0, 64),
                .prefix_length = 26U,
            },
        };
        spec.addresses.ipv4_exclude = {
            {
                .match_kind = session_detail::AdvancedFlowFilterAddressMatchKind::exact,
                .scope = AdvancedFlowFilterEndpointScope::endpoint_a,
                .value = ipv4(10, 0, 0, 92),
                .prefix_length = 32U,
            },
        };
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(
            evaluate_matching_indices(connections, filter),
            fixture_expected_indices(connections, {FixtureFlow::dns, FixtureFlow::udp_unknown_443, FixtureFlow::gtpu_tls})
        );
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.addresses.ipv6_include = {
            {
                .match_kind = session_detail::AdvancedFlowFilterAddressMatchKind::exact,
                .scope = AdvancedFlowFilterEndpointScope::endpoint_a,
                .value = ipv6({0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x31}),
                .prefix_length = 128U,
            },
        };
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(evaluate_matching_indices(connections, filter), fixture_expected_indices(connections, {FixtureFlow::ipv6_udp}));
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.addresses.ipv6_include = {
            {
                .match_kind = session_detail::AdvancedFlowFilterAddressMatchKind::cidr,
                .scope = AdvancedFlowFilterEndpointScope::either_endpoint,
                .value = ipv6({0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}),
                .prefix_length = 64U,
            },
        };
        spec.flow_protocol.include = {ProtocolId::udp};
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(evaluate_matching_indices(connections, filter), fixture_expected_indices(connections, {FixtureFlow::ipv6_udp}));
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.addresses.ipv4_include = {
            {
                .match_kind = session_detail::AdvancedFlowFilterAddressMatchKind::cidr,
                .scope = AdvancedFlowFilterEndpointScope::either_endpoint,
                .value = ipv4(10, 0, 0, 0),
                .prefix_length = 33U,
            },
        };
        const auto compile_result =
            session_detail::compile_advanced_flow_filter(spec, fixture.session.state().protocol_path_registry, fixture.default_settings);
        PFL_EXPECT(compile_result.status == AdvancedFlowFilterCompileStatus::invalid_address_predicate);
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.addresses.ipv6_include = {
            {
                .match_kind = session_detail::AdvancedFlowFilterAddressMatchKind::exact,
                .scope = AdvancedFlowFilterEndpointScope::endpoint_a,
                .value = ipv6({0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x31}),
                .prefix_length = 64U,
            },
        };
        const auto compile_result =
            session_detail::compile_advanced_flow_filter(spec, fixture.session.state().protocol_path_registry, fixture.default_settings);
        PFL_EXPECT(compile_result.status == AdvancedFlowFilterCompileStatus::invalid_address_predicate);
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.tls_version.include = {TlsVersionHint::tls13};
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(evaluate_matching_indices(connections, filter), fixture_expected_indices(connections, {FixtureFlow::tls}));
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.detected_protocol.include = {FlowProtocolHint::tls};
        spec.tls_version.exclude = {TlsVersionHint::tls13};
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(evaluate_matching_indices(connections, filter), fixture_expected_indices(connections, {FixtureFlow::gtpu_tls}));
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.quic_version.include = {QuicVersionHint::v1};
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(evaluate_matching_indices(connections, filter), fixture_expected_indices(connections, {FixtureFlow::quic}));
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.flow_protocol.include = {ProtocolId::udp};
        spec.quic_version.include = {QuicVersionHint::v1};
        spec.service.include = {
            {
                .kind = AdvancedFlowFilterServicePredicateKind::starts_with,
                .value = "quic-",
                .case_sensitivity = AdvancedFlowFilterStringCaseSensitivity::ascii_case_insensitive,
            },
        };
        const auto filter = require_compiled_filter(spec, fixture, fixture.default_settings);
        expect_indices_equal(evaluate_matching_indices(connections, filter), fixture_expected_indices(connections, {FixtureFlow::quic}));
    }
}

void run_document_model_tests() {
    ScopedTestContext context {"advanced_flow_filter/document_model"};
    auto fixture = build_fixture();
    const auto connections = listed_connections_for_fixture(fixture);
    const auto all_indices = all_fixture_indices(connections);

    {
        const AdvancedFlowFilterDocument document {};
        PFL_EXPECT(document == AdvancedFlowFilterDocument {});
        PFL_EXPECT(session_detail::make_effective_advanced_flow_filter_spec(document) == AdvancedFlowFilterSpec {});
        PFL_EXPECT(session_detail::count_configured_advanced_flow_filter_atomic_rules(document) == 0U);
        PFL_EXPECT(session_detail::count_active_advanced_flow_filter_atomic_rules(document) == 0U);
        PFL_EXPECT(session_detail::is_default_advanced_flow_filter_document(document));
    }

    {
        AdvancedFlowFilterDocument document {};
        document.configured_spec.address_family.include = {FlowAddressFamily::ipv6};

        PFL_EXPECT(session_detail::count_configured_advanced_flow_filter_atomic_rules(document) == 1U);
        PFL_EXPECT(session_detail::count_active_advanced_flow_filter_atomic_rules(document) == 1U);

        auto effective = session_detail::make_effective_advanced_flow_filter_spec(document);
        PFL_EXPECT(effective.address_family.include.size() == 1U);
        PFL_EXPECT(effective.address_family.include.front() == FlowAddressFamily::ipv6);
        expect_indices_equal(
            evaluate_matching_indices(connections, require_compiled_filter(effective, fixture, fixture.default_settings)),
            fixture_expected_indices(connections, {FixtureFlow::ipv6_udp})
        );

        document.section_states.address_family = false;
        effective = session_detail::make_effective_advanced_flow_filter_spec(document);
        PFL_EXPECT(effective.address_family == session_detail::AdvancedFlowFilterAddressFamilyCriteria {});
        PFL_EXPECT(session_detail::count_configured_advanced_flow_filter_atomic_rules(document) == 1U);
        PFL_EXPECT(session_detail::count_active_advanced_flow_filter_atomic_rules(document) == 0U);
        PFL_EXPECT(!session_detail::is_default_advanced_flow_filter_document(document));
        expect_indices_equal(
            evaluate_matching_indices(connections, require_compiled_filter(effective, fixture, fixture.default_settings)),
            all_indices
        );

        document.section_states.address_family = true;
        effective = session_detail::make_effective_advanced_flow_filter_spec(document);
        PFL_EXPECT(effective.address_family.include.size() == 1U);
        PFL_EXPECT(effective.address_family.include.front() == FlowAddressFamily::ipv6);
        PFL_EXPECT(session_detail::count_active_advanced_flow_filter_atomic_rules(document) == 1U);
    }

    {
        AdvancedFlowFilterDocument document {};
        document.configured_spec.aggregate.packet_count = AdvancedFlowFilterInclusiveRange<std::uint64_t> {.min = 10U, .max = 20U};
        document.configured_spec.aggregate.original_bytes = AdvancedFlowFilterInclusiveRange<std::uint64_t> {};
        document.configured_spec.aggregate.captured_bytes = AdvancedFlowFilterInclusiveRange<std::uint64_t> {.min = 1024U};
        document.configured_spec.time.duration_us = AdvancedFlowFilterInclusiveRange<std::uint64_t> {.max = 5000U};

        PFL_EXPECT(session_detail::count_configured_advanced_flow_filter_atomic_rules(document) == 4U);
        PFL_EXPECT(session_detail::count_active_advanced_flow_filter_atomic_rules(document) == 4U);

        document.section_states.time = false;
        const auto effective = session_detail::make_effective_advanced_flow_filter_spec(document);
        PFL_EXPECT(effective.aggregate.packet_count == document.configured_spec.aggregate.packet_count);
        PFL_EXPECT(effective.aggregate.original_bytes == document.configured_spec.aggregate.original_bytes);
        PFL_EXPECT(effective.aggregate.captured_bytes == document.configured_spec.aggregate.captured_bytes);
        PFL_EXPECT(effective.aggregate.max_original_packet_length == document.configured_spec.aggregate.max_original_packet_length);
        PFL_EXPECT(effective.aggregate.max_captured_packet_length == document.configured_spec.aggregate.max_captured_packet_length);
        PFL_EXPECT(effective.aggregate.fragmented_packet_count == document.configured_spec.aggregate.fragmented_packet_count);
        PFL_EXPECT(effective.aggregate.truncated_packet_count == document.configured_spec.aggregate.truncated_packet_count);
        PFL_EXPECT(effective.aggregate.tcp_syn_count == document.configured_spec.aggregate.tcp_syn_count);
        PFL_EXPECT(effective.aggregate.tcp_fin_count == document.configured_spec.aggregate.tcp_fin_count);
        PFL_EXPECT(effective.aggregate.tcp_rst_count == document.configured_spec.aggregate.tcp_rst_count);
        PFL_EXPECT(effective.time == session_detail::AdvancedFlowFilterTimeCriteria {});
        PFL_EXPECT(session_detail::count_configured_advanced_flow_filter_atomic_rules(document) == 4U);
        PFL_EXPECT(session_detail::count_active_advanced_flow_filter_atomic_rules(document) == 3U);
    }

    {
        AdvancedFlowFilterDocument document {};
        document.configured_spec.time.duration_us = AdvancedFlowFilterInclusiveRange<std::uint64_t> {.min = 1000U};

        PFL_EXPECT(session_detail::count_configured_advanced_flow_filter_atomic_rules(document) == 1U);
        PFL_EXPECT(session_detail::count_active_advanced_flow_filter_atomic_rules(document) == 1U);

        document.section_states.traffic = false;
        const auto effective = session_detail::make_effective_advanced_flow_filter_spec(document);
        PFL_EXPECT(effective.time.duration_us == document.configured_spec.time.duration_us);
        PFL_EXPECT(session_detail::count_configured_advanced_flow_filter_atomic_rules(document) == 1U);
        PFL_EXPECT(session_detail::count_active_advanced_flow_filter_atomic_rules(document) == 1U);
    }

    {
        AdvancedFlowFilterDocument document {};
        document.configured_spec.aggregate.packet_distribution.include = {DirectionDistribution::balanced};
        document.configured_spec.aggregate.data_distribution.exclude = {DirectionDistribution::mostly_a_to_b};
        document.configured_spec.aggregate.a_to_b_packet_count =
            AdvancedFlowFilterInclusiveRange<std::uint64_t> {.min = 10U};
        document.configured_spec.aggregate.b_to_a_original_bytes =
            AdvancedFlowFilterInclusiveRange<std::uint64_t> {.max = 2048U};

        PFL_EXPECT(session_detail::count_configured_advanced_flow_filter_atomic_rules(document) == 4U);
        PFL_EXPECT(session_detail::count_active_advanced_flow_filter_atomic_rules(document) == 4U);

        document.section_states.traffic = false;
        const auto effective = session_detail::make_effective_advanced_flow_filter_spec(document);
        PFL_EXPECT(effective.aggregate == session_detail::AdvancedFlowFilterAggregateCriteria {});
        PFL_EXPECT(session_detail::count_configured_advanced_flow_filter_atomic_rules(document) == 4U);
        PFL_EXPECT(session_detail::count_active_advanced_flow_filter_atomic_rules(document) == 0U);

        document.section_states.traffic = true;
        PFL_EXPECT(session_detail::count_active_advanced_flow_filter_atomic_rules(document) == 4U);
    }

    {
        AdvancedFlowFilterDocument document {};
        document.configured_spec.ports.include = {
            {.scope = AdvancedFlowFilterPortScope::either_endpoint, .range = {.first = 443U, .last = 443U}},
        };
        document.configured_spec.ports.exclude = {
            {.scope = AdvancedFlowFilterPortScope::endpoint_b, .range = {.first = 1U, .last = 1023U}},
        };
        document.configured_spec.addresses.ipv4_include = {
            {
                .match_kind = session_detail::AdvancedFlowFilterAddressMatchKind::exact,
                .scope = AdvancedFlowFilterEndpointScope::endpoint_a,
                .value = ipv4(10, 0, 0, 10),
                .prefix_length = 32U,
            },
        };
        document.configured_spec.service.include = {
            {
                .kind = AdvancedFlowFilterServicePredicateKind::contains,
                .value = "alpha",
                .case_sensitivity = AdvancedFlowFilterStringCaseSensitivity::ascii_case_insensitive,
            },
        };

        PFL_EXPECT(session_detail::count_configured_advanced_flow_filter_atomic_rules(document) == 4U);
        PFL_EXPECT(session_detail::count_active_advanced_flow_filter_atomic_rules(document) == 4U);

        document.section_states.service = false;
        const auto effective = session_detail::make_effective_advanced_flow_filter_spec(document);
        PFL_EXPECT(effective.ports.include.size() == 1U);
        PFL_EXPECT(effective.ports.exclude.size() == 1U);
        PFL_EXPECT(effective.addresses.ipv4_include.size() == 1U);
        PFL_EXPECT(effective.service == session_detail::AdvancedFlowFilterServiceCriteria {});
        PFL_EXPECT(session_detail::count_active_advanced_flow_filter_atomic_rules(document) == 3U);
    }

    {
        AdvancedFlowFilterDocument document {};
        document.configured_spec.protocol_path.include.push_back(AdvancedFlowFilterProtocolPathPredicate {
            .match_kind = AdvancedFlowFilterProtocolPathMatchKind::exact_path,
            .layers = {
                {.kind = ProtocolLayerKind::ethernet_ii},
                {.kind = ProtocolLayerKind::ipv4},
                {.kind = ProtocolLayerKind::tcp},
            },
        });
        document.configured_spec.protocol_path.include.push_back(AdvancedFlowFilterProtocolPathPredicate {
            .match_kind = AdvancedFlowFilterProtocolPathMatchKind::contains_layer,
            .layers = {
                {.kind = ProtocolLayerKind::vxlan, .identifier = ProtocolLayerIdentifier {
                    .kind = ProtocolLayerIdentifierKind::vxlan_vni,
                    .value = 100U,
                }},
            },
        });
        document.configured_spec.protocol_path.exclude.push_back(AdvancedFlowFilterProtocolPathPredicate {
            .match_kind = AdvancedFlowFilterProtocolPathMatchKind::contains_layer,
            .layers = {
                {.kind = ProtocolLayerKind::gtpu, .identifier = ProtocolLayerIdentifier {
                    .kind = ProtocolLayerIdentifierKind::gtpu_teid,
                    .value = 0x12345678U,
                }},
            },
        });

        PFL_EXPECT(session_detail::count_configured_advanced_flow_filter_atomic_rules(document) == 3U);
        PFL_EXPECT(session_detail::count_active_advanced_flow_filter_atomic_rules(document) == 3U);

        auto effective = session_detail::make_effective_advanced_flow_filter_spec(document);
        PFL_EXPECT(effective.protocol_path.include.size() == 2U);
        PFL_EXPECT(effective.protocol_path.exclude.size() == 1U);

        document.section_states.contains_layer = false;
        effective = session_detail::make_effective_advanced_flow_filter_spec(document);
        PFL_EXPECT(effective.protocol_path.include.size() == 1U);
        PFL_EXPECT(effective.protocol_path.include.front().match_kind == AdvancedFlowFilterProtocolPathMatchKind::exact_path);
        PFL_EXPECT(effective.protocol_path.exclude.empty());
        PFL_EXPECT(session_detail::count_active_advanced_flow_filter_atomic_rules(document) == 1U);
        expect_indices_equal(
            evaluate_matching_indices(connections, require_compiled_filter(effective, fixture, fixture.default_settings)),
            fixture_expected_indices(connections, {FixtureFlow::tls, FixtureFlow::tcp_unknown_443})
        );

        document.section_states.contains_layer = true;
        document.section_states.protocol_path = false;
        effective = session_detail::make_effective_advanced_flow_filter_spec(document);
        PFL_EXPECT(effective.protocol_path.include.size() == 1U);
        PFL_EXPECT(effective.protocol_path.include.front().match_kind == AdvancedFlowFilterProtocolPathMatchKind::contains_layer);
        PFL_EXPECT(effective.protocol_path.exclude.size() == 1U);
        PFL_EXPECT(effective.protocol_path.exclude.front().match_kind == AdvancedFlowFilterProtocolPathMatchKind::contains_layer);
        PFL_EXPECT(session_detail::count_active_advanced_flow_filter_atomic_rules(document) == 2U);
        expect_indices_equal(
            evaluate_matching_indices(connections, require_compiled_filter(effective, fixture, fixture.default_settings)),
            fixture_expected_indices(connections, {FixtureFlow::vxlan_http})
        );

        document.section_states.contains_layer = false;
        effective = session_detail::make_effective_advanced_flow_filter_spec(document);
        PFL_EXPECT(effective.protocol_path == session_detail::AdvancedFlowFilterProtocolPathCriteria {});
        PFL_EXPECT(session_detail::count_active_advanced_flow_filter_atomic_rules(document) == 0U);
    }

    {
        AdvancedFlowFilterDocument left {};
        left.configured_spec.directionality.include = {AdvancedFlowFilterDirectionality::unidirectional};
        AdvancedFlowFilterDocument right = left;
        PFL_EXPECT(left == right);

        right.section_states.contains_layer = false;
        PFL_EXPECT(!(left == right));

        right = left;
        right.configured_spec.directionality.exclude = {AdvancedFlowFilterDirectionality::bidirectional};
        PFL_EXPECT(!(left == right));
    }

    {
        AdvancedFlowFilterDocument document {};
        document.section_states.ports = false;
        PFL_EXPECT(session_detail::count_configured_advanced_flow_filter_atomic_rules(document) == 0U);
        PFL_EXPECT(session_detail::count_active_advanced_flow_filter_atomic_rules(document) == 0U);
        PFL_EXPECT(!session_detail::is_default_advanced_flow_filter_document(document));
        PFL_EXPECT(document.section_states != AdvancedFlowFilterDocumentSectionStates {});
    }
}

void run_index_roundtrip_tests() {
    ScopedTestContext context {"advanced_flow_filter/index_roundtrip"};

    {
        const auto capture_path = write_temp_pcap(
            "pfl_advanced_flow_filter_address_roundtrip.pcap",
            make_classic_pcap(std::vector<std::pair<std::uint32_t, std::vector<std::uint8_t>>> {
                {100U, make_ethernet_ipv4_tcp_packet(ipv4(192, 0, 2, 10), ipv4(198, 51, 100, 10), 41000U, 443U)},
                {200U, make_ethernet_ipv4_udp_packet(ipv4(192, 0, 2, 20), ipv4(198, 51, 100, 20), 53000U, 53U)},
                {300U, make_ethernet_ipv6_udp_with_hop_by_hop_packet(
                    ipv6({0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x41}),
                    ipv6({0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x42}),
                    54000U,
                    54001U
                )},
            })
        );
        const auto index_path = std::filesystem::temp_directory_path() / "pfl_advanced_flow_filter_address_roundtrip.idx";

        CaptureSession raw_session {};
        PFL_REQUIRE(raw_session.open_capture(capture_path));

        AdvancedFlowFilterSpec spec {};
        spec.addresses.ipv4_include = {
            {
                .match_kind = session_detail::AdvancedFlowFilterAddressMatchKind::exact,
                .scope = AdvancedFlowFilterEndpointScope::endpoint_a,
                .value = ipv4(192, 0, 2, 10),
                .prefix_length = 32U,
            },
        };

        const auto raw_matches = evaluate_matching_indices_for_session(raw_session, spec);
        PFL_EXPECT(!raw_matches.empty());
        PFL_REQUIRE(raw_session.save_index(index_path));

        CaptureSession loaded_session {};
        PFL_REQUIRE(loaded_session.load_index(index_path));
        expect_indices_equal(
            evaluate_matching_indices_for_session(loaded_session, spec),
            raw_matches
        );
    }

    {
        const auto capture_path = fixture_path("parsing/tls/tls_1_2_server_hello_4.pcap");
        const auto index_path = std::filesystem::temp_directory_path() / "pfl_advanced_flow_filter_tls_roundtrip.idx";

        CaptureSession raw_session {};
        PFL_REQUIRE(raw_session.open_capture(capture_path));

        AdvancedFlowFilterSpec spec {};
        spec.tls_version.include = {TlsVersionHint::tls12};
        const auto raw_matches = evaluate_matching_indices_for_session(raw_session, spec);
        PFL_EXPECT(!raw_matches.empty());
        PFL_REQUIRE(raw_session.save_index(index_path));

        CaptureSession loaded_session {};
        PFL_REQUIRE(loaded_session.load_index(index_path));
        expect_indices_equal(
            evaluate_matching_indices_for_session(loaded_session, spec),
            raw_matches
        );
    }

    {
        const auto capture_path = fixture_path("parsing/quic/quic_example_2.pcap");
        const auto index_path = std::filesystem::temp_directory_path() / "pfl_advanced_flow_filter_quic_roundtrip.idx";

        CaptureSession raw_session {};
        PFL_REQUIRE(raw_session.open_capture(capture_path));

        AdvancedFlowFilterSpec spec {};
        spec.quic_version.include = {QuicVersionHint::v1};
        const auto raw_matches = evaluate_matching_indices_for_session(raw_session, spec);
        PFL_EXPECT(!raw_matches.empty());
        PFL_REQUIRE(raw_session.save_index(index_path));

        CaptureSession loaded_session {};
        PFL_REQUIRE(loaded_session.load_index(index_path));
        expect_indices_equal(
            evaluate_matching_indices_for_session(loaded_session, spec),
            raw_matches
        );
    }

    {
        const auto capture_path = write_temp_pcap(
            "pfl_advanced_flow_filter_directional_roundtrip.pcap",
            make_classic_pcap(std::vector<std::pair<std::uint32_t, std::vector<std::uint8_t>>> {
                {100U, make_ethernet_ipv4_tcp_packet(ipv4(192, 0, 2, 50), ipv4(198, 51, 100, 50), 41000U, 443U)},
                {200U, make_ethernet_ipv4_tcp_packet(ipv4(192, 0, 2, 50), ipv4(198, 51, 100, 50), 41000U, 443U)},
                {300U, make_ethernet_ipv4_tcp_packet(ipv4(198, 51, 100, 50), ipv4(192, 0, 2, 50), 443U, 41000U)},
            })
        );
        const auto index_path = std::filesystem::temp_directory_path() / "pfl_advanced_flow_filter_directional_roundtrip.idx";

        CaptureSession raw_session {};
        PFL_REQUIRE(raw_session.open_capture(capture_path));

        AdvancedFlowFilterSpec spec {};
        spec.aggregate.a_to_b_packet_count = AdvancedFlowFilterInclusiveRange<std::uint64_t> {.min = 2U, .max = 2U};
        spec.aggregate.b_to_a_packet_count = AdvancedFlowFilterInclusiveRange<std::uint64_t> {.min = 1U, .max = 1U};
        spec.aggregate.packet_distribution.include = {DirectionDistribution::balanced};

        const auto raw_matches = evaluate_matching_indices_for_session(raw_session, spec);
        PFL_EXPECT(!raw_matches.empty());
        PFL_REQUIRE(raw_session.save_index(index_path));

        CaptureSession loaded_session {};
        PFL_REQUIRE(loaded_session.load_index(index_path));
        expect_indices_equal(
            evaluate_matching_indices_for_session(loaded_session, spec),
            raw_matches
        );
    }
}

void run_text_format_tests() {
    ScopedTestContext context {"advanced_flow_filter/text_format"};
    auto fixture = build_fixture();
    const auto connections = listed_connections_for_fixture(fixture);

    {
        const auto parsed = require_parse_success("format_version = 3\n");
        const auto filter = require_compiled_filter(
            session_detail::make_effective_advanced_flow_filter_spec(parsed.document),
            fixture,
            fixture.default_settings
        );
        expect_indices_equal(evaluate_matching_indices(connections, filter), all_fixture_indices(connections));
        PFL_EXPECT(parsed.document.section_states == session_detail::AdvancedFlowFilterDocumentSectionStates {});
        PFL_EXPECT(require_format_success(parsed.document) == std::string("format_version = 3\n"));
    }

    {
        const auto parsed = require_parse_success(
            "\xEF\xBB\xBF# comment\r\n"
            "format_version = 3\r\n"
            "\r\n"
            "flow_protocol.include = TCP\r\n"
            "service.contains.ci.include = \"#hash\"   # trailing comment\r\n"
        );
        const auto& spec = parsed.document.configured_spec;
        PFL_EXPECT(spec.flow_protocol.include == std::vector<ProtocolId> {ProtocolId::tcp});
        PFL_REQUIRE(spec.service.include.size() == 1U);
        PFL_EXPECT(spec.service.include.front().value == "#hash");
        PFL_EXPECT(
            require_format_success(parsed.document) ==
            std::string(
                "format_version = 3\n"
                "flow_protocol.include = tcp\n"
                "service.contains.ci.include = \"#hash\"\n"
            )
        );
    }

    {
        expect_parse_status("# only comment\n", AdvancedFlowFilterTextParseStatus::missing_format_version);
        expect_parse_status("flow_protocol.include = tcp\n", AdvancedFlowFilterTextParseStatus::missing_format_version);

        const auto duplicate_version = session_detail::parse_advanced_flow_filter_text(
            "format_version = 3\nformat_version = 3\n"
        );
        PFL_EXPECT(duplicate_version.status == AdvancedFlowFilterTextParseStatus::duplicate_format_version);
        PFL_REQUIRE(duplicate_version.issue.has_value());
        PFL_EXPECT(duplicate_version.issue->line == 2U);

        expect_parse_status("format_version = 1\n", AdvancedFlowFilterTextParseStatus::unsupported_format_version);
        expect_parse_status("format_version = 99\n", AdvancedFlowFilterTextParseStatus::unsupported_format_version);

        const auto unknown_key = session_detail::parse_advanced_flow_filter_text(
            "format_version = 3\nunknown.key = value\n"
        );
        PFL_EXPECT(unknown_key.status == AdvancedFlowFilterTextParseStatus::unknown_key);
        PFL_REQUIRE(unknown_key.issue.has_value());
        PFL_EXPECT(unknown_key.issue->line == 2U);
        PFL_EXPECT(unknown_key.issue->key == "unknown.key");

        expect_parse_status("format_version = 3\nflow_protocol.include tcp\n", AdvancedFlowFilterTextParseStatus::malformed_assignment);
        expect_parse_status("format_version = 3\npacket_count.min = 1\npacket_count.min = 2\n",
                            AdvancedFlowFilterTextParseStatus::duplicate_scalar_key);

        const auto invalid_enum = session_detail::parse_advanced_flow_filter_text(
            "format_version = 3\ndirectionality.include = any\n"
        );
        PFL_EXPECT(invalid_enum.status == AdvancedFlowFilterTextParseStatus::invalid_enum_token);
        PFL_REQUIRE(invalid_enum.issue.has_value());
        PFL_EXPECT(invalid_enum.issue->line == 2U);
        PFL_EXPECT(invalid_enum.issue->key == "directionality.include");
        PFL_EXPECT(invalid_enum.issue->token == "any");
    }

    {
        const auto whole_seconds =
            session_detail::parse_advanced_flow_filter_utc_timestamp_text("2026-08-27T14:32:17Z");
        PFL_REQUIRE(whole_seconds.ok);
        PFL_EXPECT(!whole_seconds.overflow);
        const auto whole_seconds_formatted =
            session_detail::format_advanced_flow_filter_utc_timestamp_text(whole_seconds.value_us);
        PFL_REQUIRE(whole_seconds_formatted.has_value());
        PFL_EXPECT(*whole_seconds_formatted == "2026-08-27T14:32:17.000000Z");

        const auto fractional_tenths =
            session_detail::parse_advanced_flow_filter_utc_timestamp_text("2026-08-27T14:32:17.1Z");
        PFL_REQUIRE(fractional_tenths.ok);
        PFL_REQUIRE(session_detail::format_advanced_flow_filter_utc_timestamp_text(fractional_tenths.value_us).has_value());
        PFL_EXPECT(
            *session_detail::format_advanced_flow_filter_utc_timestamp_text(fractional_tenths.value_us) ==
            "2026-08-27T14:32:17.100000Z"
        );

        const auto fractional_millis =
            session_detail::parse_advanced_flow_filter_utc_timestamp_text("2026-08-27T14:32:17.123Z");
        PFL_REQUIRE(fractional_millis.ok);
        PFL_REQUIRE(session_detail::format_advanced_flow_filter_utc_timestamp_text(fractional_millis.value_us).has_value());
        PFL_EXPECT(
            *session_detail::format_advanced_flow_filter_utc_timestamp_text(fractional_millis.value_us) ==
            "2026-08-27T14:32:17.123000Z"
        );

        const auto fractional_micros =
            session_detail::parse_advanced_flow_filter_utc_timestamp_text("2026-08-27T14:32:17.123456Z");
        PFL_REQUIRE(fractional_micros.ok);
        const auto fractional_micros_formatted =
            session_detail::format_advanced_flow_filter_utc_timestamp_text(fractional_micros.value_us);
        PFL_REQUIRE(fractional_micros_formatted.has_value());
        PFL_EXPECT(*fractional_micros_formatted == "2026-08-27T14:32:17.123456Z");
        const auto fractional_micros_reparsed =
            session_detail::parse_advanced_flow_filter_utc_timestamp_text(*fractional_micros_formatted);
        PFL_REQUIRE(fractional_micros_reparsed.ok);
        PFL_EXPECT(fractional_micros_reparsed.value_us == fractional_micros.value_us);

        PFL_EXPECT(session_detail::parse_advanced_flow_filter_utc_timestamp_text("2024-02-29T12:34:56Z").ok);
        PFL_EXPECT(!session_detail::parse_advanced_flow_filter_utc_timestamp_text("2023-02-29T12:34:56Z").ok);
        PFL_EXPECT(!session_detail::parse_advanced_flow_filter_utc_timestamp_text("2026-13-27T14:32:17Z").ok);
        PFL_EXPECT(!session_detail::parse_advanced_flow_filter_utc_timestamp_text("2026-08-32T14:32:17Z").ok);
        PFL_EXPECT(!session_detail::parse_advanced_flow_filter_utc_timestamp_text("2026-08-27T24:32:17Z").ok);
        PFL_EXPECT(!session_detail::parse_advanced_flow_filter_utc_timestamp_text("2026-08-27T14:60:17Z").ok);
        PFL_EXPECT(!session_detail::parse_advanced_flow_filter_utc_timestamp_text("2026-08-27T14:32:60Z").ok);
        PFL_EXPECT(!session_detail::parse_advanced_flow_filter_utc_timestamp_text("2026-08-27T14:32:17.1234567Z").ok);
        PFL_EXPECT(!session_detail::parse_advanced_flow_filter_utc_timestamp_text("2026-08-27T14:32:17+05:00").ok);
        PFL_EXPECT(!session_detail::parse_advanced_flow_filter_utc_timestamp_text("2026-08-27T14:32:17").ok);
        PFL_EXPECT(!session_detail::parse_advanced_flow_filter_utc_timestamp_text("not-a-timestamp").ok);
        PFL_EXPECT(!session_detail::parse_advanced_flow_filter_utc_timestamp_text("0000-01-01T00:00:00Z").ok);
        PFL_EXPECT(!session_detail::format_advanced_flow_filter_utc_timestamp_text(std::numeric_limits<std::uint64_t>::max()).has_value());
    }

    {
        const auto parsed = require_parse_success(
            "format_version = 3\n"
            "section.time.enabled = false\n"
            "time.start.from = \"2026-08-27T14:32:17Z\"\n"
            "time.start.to = \"2026-08-27T14:35:00Z\"\n"
            "time.end.from = \"2026-08-27T14:40:00.25Z\"\n"
            "time.end.to = \"2026-08-27T14:45:00.123456Z\"\n"
            "time.overlap.from = \"2026-08-27T14:33:00.5Z\"\n"
            "time.overlap.to = \"2026-08-27T14:36:00Z\"\n"
            "time.duration.min = 100ms\n"
            "time.duration.max = 30s\n"
        );
        const auto& spec = parsed.document.configured_spec;
        PFL_EXPECT(parsed.document.section_states.time == false);
        PFL_REQUIRE(spec.time.start_us.has_value());
        PFL_REQUIRE(spec.time.end_us.has_value());
        PFL_REQUIRE(spec.time.overlap_us.has_value());
        PFL_REQUIRE(spec.time.duration_us.has_value());
        const auto formatted = require_format_success(parsed.document);
        PFL_EXPECT(formatted.find("section.time.enabled = false\n") != std::string::npos);
        PFL_EXPECT(formatted.find("time.start.from = \"2026-08-27T14:32:17.000000Z\"\n") != std::string::npos);
        PFL_EXPECT(formatted.find("time.start.to = \"2026-08-27T14:35:00.000000Z\"\n") != std::string::npos);
        PFL_EXPECT(formatted.find("time.end.from = \"2026-08-27T14:40:00.250000Z\"\n") != std::string::npos);
        PFL_EXPECT(formatted.find("time.end.to = \"2026-08-27T14:45:00.123456Z\"\n") != std::string::npos);
        PFL_EXPECT(formatted.find("time.overlap.from = \"2026-08-27T14:33:00.500000Z\"\n") != std::string::npos);
        PFL_EXPECT(formatted.find("time.overlap.to = \"2026-08-27T14:36:00.000000Z\"\n") != std::string::npos);
        PFL_EXPECT(formatted.find("time.duration.min = 100ms\n") != std::string::npos);
        PFL_EXPECT(formatted.find("time.duration.max = 30s\n") != std::string::npos);
    }

    {
        const auto parsed = require_parse_success(
            "format_version = 3\n"
            "section.address_family.enabled = false\n"
            "section.flow_protocol.enabled = FALSE\n"
            "section.detected_protocol.enabled = false\n"
            "section.tls_version.enabled = false\n"
            "section.quic_version.enabled = false\n"
            "section.directionality.enabled = false\n"
            "section.ports.enabled = false\n"
            "section.ip_addresses.enabled = false\n"
            "section.time.enabled = false\n"
            "section.traffic.enabled = false\n"
            "section.service.enabled = false\n"
            "section.protocol_path.enabled = false\n"
            "section.contains_layer.enabled = false\n"
        );
        PFL_EXPECT(parsed.document.section_states.address_family == false);
        PFL_EXPECT(parsed.document.section_states.flow_protocol == false);
        PFL_EXPECT(parsed.document.section_states.detected_protocol == false);
        PFL_EXPECT(parsed.document.section_states.tls_version == false);
        PFL_EXPECT(parsed.document.section_states.quic_version == false);
        PFL_EXPECT(parsed.document.section_states.directionality == false);
        PFL_EXPECT(parsed.document.section_states.ports == false);
        PFL_EXPECT(parsed.document.section_states.ip_addresses == false);
        PFL_EXPECT(parsed.document.section_states.time == false);
        PFL_EXPECT(parsed.document.section_states.traffic == false);
        PFL_EXPECT(parsed.document.section_states.service == false);
        PFL_EXPECT(parsed.document.section_states.protocol_path == false);
        PFL_EXPECT(parsed.document.section_states.contains_layer == false);
        PFL_EXPECT(
            require_format_success(parsed.document) ==
            std::string(
                "format_version = 3\n"
                "section.address_family.enabled = false\n"
                "section.flow_protocol.enabled = false\n"
                "section.detected_protocol.enabled = false\n"
                "section.tls_version.enabled = false\n"
                "section.quic_version.enabled = false\n"
                "section.directionality.enabled = false\n"
                "section.ports.enabled = false\n"
                "section.ip_addresses.enabled = false\n"
                "section.time.enabled = false\n"
                "section.traffic.enabled = false\n"
                "section.service.enabled = false\n"
                "section.protocol_path.enabled = false\n"
                "section.contains_layer.enabled = false\n"
            )
        );

        const auto explicit_true = require_parse_success(
            "format_version = 3\n"
            "section.ports.enabled = true\n"
            "port.either.include = 443\n"
        );
        PFL_EXPECT(explicit_true.document.section_states.ports == true);
        PFL_EXPECT(
            require_format_success(explicit_true.document) ==
            std::string(
                "format_version = 3\n"
                "port.either.include = 443\n"
            )
        );

        expect_parse_status(
            "format_version = 3\nsection.unknown.enabled = false\n",
            AdvancedFlowFilterTextParseStatus::unknown_key
        );
        expect_parse_status(
            "format_version = 3\nsection.ports.enabled = maybe\n",
            AdvancedFlowFilterTextParseStatus::invalid_value
        );
        expect_parse_status(
            "format_version = 3\nsection.ports.enabled = false\nsection.ports.enabled = true\n",
            AdvancedFlowFilterTextParseStatus::duplicate_scalar_key
        );
    }

    {
        const auto parsed = require_parse_success(
            "format_version = 3\n"
            "address_family.include = IPv4\n"
            "address_family.include = ipv6\n"
            "address_family.exclude = IPV6\n"
        );
        const auto& spec = parsed.document.configured_spec;
        PFL_EXPECT((spec.address_family.include == std::vector<FlowAddressFamily> {
            FlowAddressFamily::ipv4,
            FlowAddressFamily::ipv6,
        }));
        PFL_EXPECT((spec.address_family.exclude == std::vector<FlowAddressFamily> {
            FlowAddressFamily::ipv6,
        }));
        PFL_EXPECT(
            require_format_success(parsed.document) ==
            std::string(
                "format_version = 3\n"
                "address_family.include = ipv4\n"
                "address_family.include = ipv6\n"
                "address_family.exclude = ipv6\n"
            )
        );
    }

    {
        const auto parsed = require_parse_success(
            "format_version = 3\n"
            "detected_protocol.include = MqTt\n"
            "detected_protocol.include = AMQP\n"
            "detected_protocol.include = NTP\n"
        );
        const auto& spec = parsed.document.configured_spec;
        PFL_EXPECT((spec.detected_protocol.include == std::vector<FlowProtocolHint> {
            FlowProtocolHint::mqtt,
            FlowProtocolHint::amqp,
            FlowProtocolHint::ntp,
        }));
        PFL_EXPECT(
            require_format_success(parsed.document) ==
            std::string(
                "format_version = 3\n"
                "detected_protocol.include = mqtt\n"
                "detected_protocol.include = amqp\n"
                "detected_protocol.include = ntp\n"
            )
        );
    }

    {
        const auto invalid_family = session_detail::parse_advanced_flow_filter_text(
            "format_version = 3\n"
            "address_family.include = ipx\n"
        );
        PFL_EXPECT(invalid_family.status == AdvancedFlowFilterTextParseStatus::invalid_enum_token);
        PFL_REQUIRE(invalid_family.issue.has_value());
        PFL_EXPECT(invalid_family.issue->line == 2U);
        PFL_EXPECT(invalid_family.issue->key == "address_family.include");
        PFL_EXPECT(invalid_family.issue->token == "ipx");
    }

    {
        const auto parsed = require_parse_success(
            "format_version = 3\n"
            "address_family.include = IPv4\n"
            "flow_protocol.include = TCP\n"
            "flow_protocol.include = udp\n"
            "flow_protocol.exclude = IcmpV6\n"
            "detected_protocol.include = TLS\n"
            "detected_protocol.exclude = mDns\n"
            "tls_version.include = TLS1_3\n"
            "quic_version.exclude = Draft29\n"
            "directionality.include = BIDIRECTIONAL\n"
        );

        const auto& spec = parsed.document.configured_spec;
        PFL_EXPECT((spec.flow_protocol.include == std::vector<ProtocolId> {ProtocolId::tcp, ProtocolId::udp}));
        PFL_EXPECT((spec.flow_protocol.exclude == std::vector<ProtocolId> {ProtocolId::icmpv6}));
        PFL_EXPECT((spec.detected_protocol.include == std::vector<FlowProtocolHint> {FlowProtocolHint::tls}));
        PFL_EXPECT((spec.detected_protocol.exclude == std::vector<FlowProtocolHint> {FlowProtocolHint::mdns}));
        PFL_EXPECT((spec.tls_version.include == std::vector<TlsVersionHint> {TlsVersionHint::tls13}));
        PFL_EXPECT((spec.quic_version.exclude == std::vector<QuicVersionHint> {QuicVersionHint::draft29}));
        PFL_EXPECT((spec.address_family.include == std::vector<FlowAddressFamily> {FlowAddressFamily::ipv4}));
        PFL_EXPECT((
            spec.directionality.include ==
            std::vector<AdvancedFlowFilterDirectionality> {AdvancedFlowFilterDirectionality::bidirectional}
        ));

        PFL_EXPECT(
            require_format_success(parsed.document) ==
            std::string(
                "format_version = 3\n"
                "address_family.include = ipv4\n"
                "flow_protocol.include = tcp\n"
                "flow_protocol.include = udp\n"
                "flow_protocol.exclude = icmpv6\n"
                "detected_protocol.include = tls\n"
                "detected_protocol.exclude = mdns\n"
                "tls_version.include = tls1_3\n"
                "quic_version.exclude = draft29\n"
                "directionality.include = bidirectional\n"
            )
        );
    }

    expect_parse_status(
        "format_version = 3\n"
        "detected_protocol.include = possible_tls\n",
        AdvancedFlowFilterTextParseStatus::invalid_enum_token
    );
    expect_parse_status(
        "format_version = 3\n"
        "detected_protocol.include = possible_quic\n",
        AdvancedFlowFilterTextParseStatus::invalid_enum_token
    );

    {
        const auto parsed = require_parse_success(
            "format_version = 3\n"
            "port.either.include = 443\n"
            "port.a.include = 53000-53010\n"
            "port.b.exclude = 1-1023\n"
        );
        const auto& spec = parsed.document.configured_spec;
        PFL_REQUIRE(spec.ports.include.size() == 2U);
        PFL_EXPECT(spec.ports.include[0].scope == AdvancedFlowFilterPortScope::either_endpoint);
        PFL_EXPECT(spec.ports.include[0].range.first == 443U);
        PFL_EXPECT(spec.ports.include[0].range.last == 443U);
        PFL_EXPECT(spec.ports.include[1].scope == AdvancedFlowFilterPortScope::endpoint_a);
        PFL_EXPECT(spec.ports.include[1].range.first == 53000U);
        PFL_EXPECT(spec.ports.include[1].range.last == 53010U);
        PFL_REQUIRE(spec.ports.exclude.size() == 1U);
        PFL_EXPECT(spec.ports.exclude[0].scope == AdvancedFlowFilterPortScope::endpoint_b);
        PFL_EXPECT(spec.ports.exclude[0].range.first == 1U);
        PFL_EXPECT(spec.ports.exclude[0].range.last == 1023U);

        expect_parse_status("format_version = 3\nport.either.include = 65536\n", AdvancedFlowFilterTextParseStatus::numeric_overflow);
        expect_parse_status("format_version = 3\nport.either.include = 9000-8000\n", AdvancedFlowFilterTextParseStatus::invalid_value);
        expect_parse_status("format_version = 3\nport.either.include = 100-200-300\n", AdvancedFlowFilterTextParseStatus::invalid_value);
    }

    {
        const auto parsed = require_parse_success(
            "format_version = 3\n"
            "packet_count.min = 100\n"
            "packet_count.max = 200\n"
            "original_bytes.min = 1MiB\n"
            "original_bytes.max = 1536B\n"
            "captured_bytes.min = 2048\n"
            "captured_bytes.max = 2GiB\n"
            "time.duration.min = 1500ms\n"
            "time.duration.max = 2h\n"
            "fragmented_packet_count.min = 1\n"
            "fragmented_packet_count.max = 2\n"
            "truncated_packet_count.min = 3\n"
            "truncated_packet_count.max = 4\n"
            "tcp_syn_count.min = 5\n"
            "tcp_syn_count.max = 6\n"
            "tcp_fin_count.min = 7\n"
            "tcp_fin_count.max = 8\n"
            "tcp_rst_count.min = 9\n"
            "tcp_rst_count.max = 10\n"
            "max_original_packet_length.min = 1500\n"
            "max_original_packet_length.max = 9000B\n"
            "max_captured_packet_length.min = 1024B\n"
            "max_captured_packet_length.max = 1KiB\n"
        );

        const auto& spec = parsed.document.configured_spec;
        PFL_REQUIRE(spec.aggregate.packet_count.has_value());
        PFL_EXPECT(spec.aggregate.packet_count->min == 100U);
        PFL_EXPECT(spec.aggregate.packet_count->max == 200U);
        PFL_REQUIRE(spec.aggregate.original_bytes.has_value());
        PFL_EXPECT(spec.aggregate.original_bytes->min == 1048576U);
        PFL_EXPECT(spec.aggregate.original_bytes->max == 1536U);
        PFL_REQUIRE(spec.aggregate.captured_bytes.has_value());
        PFL_EXPECT(spec.aggregate.captured_bytes->min == 2048U);
        PFL_EXPECT(spec.aggregate.captured_bytes->max == 2147483648ULL);
        PFL_REQUIRE(spec.time.duration_us.has_value());
        PFL_EXPECT(spec.time.duration_us->min == 1500000U);
        PFL_EXPECT(spec.time.duration_us->max == 7200000000ULL);
        PFL_REQUIRE(spec.aggregate.max_original_packet_length.has_value());
        PFL_EXPECT(spec.aggregate.max_original_packet_length->min == 1500U);
        PFL_EXPECT(spec.aggregate.max_original_packet_length->max == 9000U);
        PFL_REQUIRE(spec.aggregate.max_captured_packet_length.has_value());
        PFL_EXPECT(spec.aggregate.max_captured_packet_length->min == 1024U);
        PFL_EXPECT(spec.aggregate.max_captured_packet_length->max == 1024U);

        expect_parse_status("format_version = 3\noriginal_bytes.min = 1MB\n", AdvancedFlowFilterTextParseStatus::invalid_value);
        expect_parse_status("format_version = 3\ncaptured_bytes.min = 16777216TiB\n", AdvancedFlowFilterTextParseStatus::numeric_overflow);
        expect_parse_status("format_version = 3\ntime.duration.min = 18446744073709551615h\n", AdvancedFlowFilterTextParseStatus::numeric_overflow);
    }

    {
        const auto parsed = require_parse_success(
            "format_version = 3\n"
            "section.traffic.enabled = false\n"
            "traffic.packet_distribution.include = balanced\n"
            "traffic.packet_distribution.exclude = mostly_b_to_a\n"
            "traffic.data_distribution.include = mostly_a_to_b\n"
            "traffic.data_distribution.exclude = balanced\n"
            "traffic.a_to_b.packet_count.min = 10\n"
            "traffic.a_to_b.packet_count.max = 20\n"
            "traffic.b_to_a.packet_count.max = 1\n"
            "traffic.a_to_b.original_bytes.min = 2KiB\n"
            "traffic.b_to_a.original_bytes.max = 1MiB\n"
        );
        const auto& aggregate = parsed.document.configured_spec.aggregate;
        PFL_EXPECT(parsed.document.section_states.traffic == false);
        PFL_EXPECT((aggregate.packet_distribution.include == std::vector<DirectionDistribution> {
            DirectionDistribution::balanced
        }));
        PFL_EXPECT((aggregate.packet_distribution.exclude == std::vector<DirectionDistribution> {
            DirectionDistribution::mostly_b_to_a
        }));
        PFL_EXPECT((aggregate.data_distribution.include == std::vector<DirectionDistribution> {
            DirectionDistribution::mostly_a_to_b
        }));
        PFL_EXPECT((aggregate.data_distribution.exclude == std::vector<DirectionDistribution> {
            DirectionDistribution::balanced
        }));
        PFL_REQUIRE(aggregate.a_to_b_packet_count.has_value());
        PFL_REQUIRE(aggregate.b_to_a_packet_count.has_value());
        PFL_REQUIRE(aggregate.a_to_b_original_bytes.has_value());
        PFL_REQUIRE(aggregate.b_to_a_original_bytes.has_value());
        PFL_EXPECT(aggregate.a_to_b_packet_count->min == 10U);
        PFL_EXPECT(aggregate.a_to_b_packet_count->max == 20U);
        PFL_EXPECT(!aggregate.b_to_a_packet_count->min.has_value());
        PFL_EXPECT(aggregate.b_to_a_packet_count->max == 1U);
        PFL_EXPECT(aggregate.a_to_b_original_bytes->min == 2048U);
        PFL_EXPECT(aggregate.b_to_a_original_bytes->max == 1048576U);
        PFL_EXPECT(
            require_format_success(parsed.document) ==
            std::string(
                "format_version = 3\n"
                "section.traffic.enabled = false\n"
                "traffic.packet_distribution.include = balanced\n"
                "traffic.packet_distribution.exclude = mostly_b_to_a\n"
                "traffic.data_distribution.include = mostly_a_to_b\n"
                "traffic.data_distribution.exclude = balanced\n"
                "traffic.a_to_b.packet_count.min = 10\n"
                "traffic.a_to_b.packet_count.max = 20\n"
                "traffic.b_to_a.packet_count.max = 1\n"
                "traffic.a_to_b.original_bytes.min = 2KiB\n"
                "traffic.b_to_a.original_bytes.max = 1MiB\n"
            )
        );
        const auto effective = session_detail::make_effective_advanced_flow_filter_spec(parsed.document);
        PFL_EXPECT(effective.aggregate == session_detail::AdvancedFlowFilterAggregateCriteria {});
    }

    {
        const auto parsed = require_parse_success(
            "format_version = 3\n"
            "ip.either.include = 192.0.2.10\n"
            "ip.a.exclude = 10.0.0.0/8\n"
            "ip.b.include = 2001:db8::1\n"
            "ip.either.exclude = 2001:db8::/32\n"
        );
        const auto& spec = parsed.document.configured_spec;
        PFL_REQUIRE(spec.addresses.ipv4_include.size() == 1U);
        PFL_EXPECT(spec.addresses.ipv4_include[0].match_kind == session_detail::AdvancedFlowFilterAddressMatchKind::exact);
        PFL_EXPECT(spec.addresses.ipv4_include[0].prefix_length == 32U);
        PFL_REQUIRE(spec.addresses.ipv4_exclude.size() == 1U);
        PFL_EXPECT(spec.addresses.ipv4_exclude[0].match_kind == session_detail::AdvancedFlowFilterAddressMatchKind::cidr);
        PFL_EXPECT(spec.addresses.ipv4_exclude[0].prefix_length == 8U);
        PFL_REQUIRE(spec.addresses.ipv6_include.size() == 1U);
        PFL_EXPECT(spec.addresses.ipv6_include[0].match_kind == session_detail::AdvancedFlowFilterAddressMatchKind::exact);
        PFL_EXPECT(spec.addresses.ipv6_include[0].prefix_length == 128U);
        PFL_REQUIRE(spec.addresses.ipv6_exclude.size() == 1U);
        PFL_EXPECT(spec.addresses.ipv6_exclude[0].match_kind == session_detail::AdvancedFlowFilterAddressMatchKind::cidr);
        PFL_EXPECT(spec.addresses.ipv6_exclude[0].prefix_length == 32U);

        expect_parse_status("format_version = 3\nip.either.include = 300.1.2.3\n", AdvancedFlowFilterTextParseStatus::invalid_ip_address);
        expect_parse_status("format_version = 3\nip.either.include = 2001:::1\n", AdvancedFlowFilterTextParseStatus::invalid_ip_address);
    }

    {
        const auto parsed = require_parse_success(
            "format_version = 3\n"
            "service.state.include = known\n"
            "service.state.exclude = unknown\n"
            "service.equals.ci.include = \"Example # Service\"\n"
            "service.starts_with.cs.exclude = \"TEST\\\\prefix\"\n"
            "service.contains.ci.include = \"line\\nvalue\\t#\"\n"
        );
        const auto& spec = parsed.document.configured_spec;
        PFL_REQUIRE(spec.service.include.size() == 3U);
        PFL_EXPECT(spec.service.include[0].kind == AdvancedFlowFilterServicePredicateKind::known);
        PFL_EXPECT(spec.service.include[1].kind == AdvancedFlowFilterServicePredicateKind::equals);
        PFL_EXPECT(spec.service.include[1].value == "Example # Service");
        PFL_EXPECT(spec.service.include[2].value == "line\nvalue\t#");
        PFL_REQUIRE(spec.service.exclude.size() == 2U);
        PFL_EXPECT(spec.service.exclude[0].kind == AdvancedFlowFilterServicePredicateKind::unknown);
        PFL_EXPECT(spec.service.exclude[1].value == "TEST\\prefix");

        expect_parse_status("format_version = 3\nservice.contains.ci.include = \"bad\\q\"\n", AdvancedFlowFilterTextParseStatus::invalid_escape);
        expect_parse_status("format_version = 3\nservice.contains.ci.include = \"unterminated\n", AdvancedFlowFilterTextParseStatus::unterminated_string);
    }

    {
        const auto parsed = require_parse_success(
            "format_version = 3\n"
            "protocol_path.exact.include = EthernetII > IPv4 > TCP\n"
            "protocol_path.prefix.include = EthernetII > VLAN(vid=100) > MPLS(label=16050) > IPv6\n"
            "protocol_path.contains.include = VXLAN(vni=42)\n"
            "protocol_path.contains.exclude = Geneve(vni=7)\n"
            "protocol_path.contains.include = GTP-U(teid=0x12345678)\n"
            "protocol_path.contains.include = GRE(key=0x00001234)\n"
            "protocol_path.contains.include = PBB(isid=0x123456)\n"
            "protocol_path.contains.include = AH(spi=0x11111111)\n"
            "protocol_path.contains.include = ESP(spi=0x01020304)\n"
            "protocol_path.contains.include = IEEE 802.3\n"
            "protocol_path.contains.include = LLC/SNAP\n"
            "protocol_path.contains.include = LinuxSll\n"
            "protocol_path.contains.include = LinuxSll2\n"
            "protocol_path.contains.include = MPLS PW\n"
            "protocol_path.contains.include = PPPoE\n"
            "protocol_path.contains.include = PPP\n"
            "protocol_path.contains.include = MACsec\n"
            "protocol_path.contains.include = SCTP\n"
            "protocol_path.contains.include = ICMP\n"
            "protocol_path.contains.include = ICMPv6\n"
            "protocol_path.contains.include = ARP\n"
            "protocol_path.contains.include = UDP\n"
        );
        const auto& spec = parsed.document.configured_spec;
        PFL_REQUIRE(spec.protocol_path.include.size() == 21U);
        PFL_REQUIRE(spec.protocol_path.exclude.size() == 1U);
        PFL_EXPECT(spec.protocol_path.include[0].match_kind == AdvancedFlowFilterProtocolPathMatchKind::exact_path);
        PFL_EXPECT(spec.protocol_path.include[1].match_kind == AdvancedFlowFilterProtocolPathMatchKind::path_prefix);
        PFL_EXPECT(spec.protocol_path.include[2].match_kind == AdvancedFlowFilterProtocolPathMatchKind::contains_layer);
        PFL_EXPECT(spec.protocol_path.include[2].layers[0].kind == ProtocolLayerKind::vxlan);
        PFL_EXPECT(spec.protocol_path.include[2].layers[0].identifier->value == 42U);
        PFL_EXPECT(spec.protocol_path.include[4].layers[0].identifier->kind == ProtocolLayerIdentifierKind::gre_key);

        expect_parse_status("format_version = 3\nprotocol_path.contains.include = VLAN(vid=100) > IPv4\n",
                            AdvancedFlowFilterTextParseStatus::invalid_protocol_path_syntax);
        expect_parse_status("format_version = 3\nprotocol_path.contains.include = UnknownLayer\n",
                            AdvancedFlowFilterTextParseStatus::invalid_protocol_path_syntax);
        expect_parse_status("format_version = 3\nprotocol_path.contains.include = VLAN(foo=1)\n",
                            AdvancedFlowFilterTextParseStatus::invalid_protocol_path_syntax);

        const auto identifier_bearing_paths = require_parse_success(
            "format_version = 3\n"
            "protocol_path.prefix.include = EthernetII > IPv4 > UDP > Geneve(vni=100)\n"
            "protocol_path.exact.include = EthernetII > IPv4 > UDP > GTP-U(teid=0x01020304) > IPv4 > TCP\n"
            "protocol_path.contains.include = AH(spi=0x11111111)\n"
        );
        PFL_REQUIRE(identifier_bearing_paths.document.configured_spec.protocol_path.include.size() == 3U);
        const auto& geneve_prefix = identifier_bearing_paths.document.configured_spec.protocol_path.include[0];
        PFL_EXPECT(geneve_prefix.match_kind == AdvancedFlowFilterProtocolPathMatchKind::path_prefix);
        PFL_REQUIRE(geneve_prefix.layers.size() == 4U);
        PFL_EXPECT(geneve_prefix.layers[3].kind == ProtocolLayerKind::geneve);
        PFL_REQUIRE(geneve_prefix.layers[3].identifier.has_value());
        PFL_EXPECT(geneve_prefix.layers[3].identifier->kind == ProtocolLayerIdentifierKind::geneve_vni);
        PFL_EXPECT(geneve_prefix.layers[3].identifier->value == 100U);

        const auto& gtpu_exact = identifier_bearing_paths.document.configured_spec.protocol_path.include[1];
        PFL_EXPECT(gtpu_exact.match_kind == AdvancedFlowFilterProtocolPathMatchKind::exact_path);
        PFL_REQUIRE(gtpu_exact.layers.size() == 6U);
        PFL_EXPECT(gtpu_exact.layers[3].kind == ProtocolLayerKind::gtpu);
        PFL_REQUIRE(gtpu_exact.layers[3].identifier.has_value());
        PFL_EXPECT(gtpu_exact.layers[3].identifier->kind == ProtocolLayerIdentifierKind::gtpu_teid);
        PFL_EXPECT(gtpu_exact.layers[3].identifier->value == 0x01020304U);

        const auto& ah_contains = identifier_bearing_paths.document.configured_spec.protocol_path.include[2];
        PFL_EXPECT(ah_contains.match_kind == AdvancedFlowFilterProtocolPathMatchKind::contains_layer);
        PFL_REQUIRE(ah_contains.layers.size() == 1U);
        PFL_EXPECT(ah_contains.layers[0].kind == ProtocolLayerKind::ah);
        PFL_REQUIRE(ah_contains.layers[0].identifier.has_value());
        PFL_EXPECT(ah_contains.layers[0].identifier->kind == ProtocolLayerIdentifierKind::ah_spi);
        PFL_EXPECT(ah_contains.layers[0].identifier->value == 0x11111111U);

        const auto invalid_protocol_path = session_detail::parse_advanced_flow_filter_text(
            "format_version = 3\nprotocol_path.contains.include = ESP(key=1)\n"
        );
        PFL_EXPECT(invalid_protocol_path.status == AdvancedFlowFilterTextParseStatus::invalid_protocol_path_syntax);
        PFL_REQUIRE(invalid_protocol_path.issue.has_value());
        PFL_EXPECT(invalid_protocol_path.issue->line == 2U);
        PFL_EXPECT(invalid_protocol_path.issue->key == "protocol_path.contains.include");
        PFL_EXPECT(invalid_protocol_path.issue->token == "ESP(key=1)");

        const auto quoted_equals_service = require_parse_success(
            "format_version = 3\n"
            "service.contains.ci.include = \"a=b\"\n"
        );
        PFL_REQUIRE(quoted_equals_service.document.configured_spec.service.include.size() == 1U);
        PFL_EXPECT(quoted_equals_service.document.configured_spec.service.include[0].value == "a=b");
    }

    {
        const auto formatted_shape = require_parse_success(
            "format_version = 3\n"
            "protocol_path.prefix.include = EthernetII > IPv4 > UDP > Geneve > EthernetII > IPv4 > TCP\n"
            "protocol_path.prefix.include = EthernetII > IPv4 > UDP > Geneve(vni=100)\n"
            "protocol_path.exact.include = EthernetII > IPv4 > UDP > GTP-U(teid=0x01020304) > IPv4 > TCP\n"
            "protocol_path.contains.include = VLAN\n"
        );
        PFL_REQUIRE(formatted_shape.document.configured_spec.protocol_path.include.size() == 4U);
    }

    {
        const auto realistic_tls_text =
            "format_version = 3\n"
            "flow_protocol.include = tcp\n"
            "detected_protocol.include = tls\n"
            "tls_version.include = tls1_3\n"
            "port.either.include = 443\n"
            "packet_count.min = 100\n"
            "original_bytes.min = 1KiB\n"
            "time.duration.min = 1s\n"
            "ip.either.include = 10.0.0.0/8\n"
            "directionality.include = bidirectional\n"
            "service.contains.ci.include = \"example\"\n";
        const auto parsed = require_parse_success(realistic_tls_text);
        const auto filter = require_compiled_filter(
            session_detail::make_effective_advanced_flow_filter_spec(parsed.document),
            fixture,
            fixture.default_settings
        );
        expect_indices_equal(evaluate_matching_indices(connections, filter), fixture_expected_indices(connections, {FixtureFlow::tls}));
        expect_round_trip_stable(parsed.document.configured_spec);
    }

    {
        const auto realistic_quic_text =
            "format_version = 3\n"
            "flow_protocol.include = udp\n"
            "detected_protocol.include = quic\n"
            "quic_version.include = v1\n"
            "port.either.include = 443\n"
            "packet_count.min = 7\n"
            "captured_bytes.min = 720B\n"
            "time.duration.max = 10s\n"
            "ip.a.include = 10.0.0.92\n"
            "directionality.include = unidirectional\n"
            "service.starts_with.ci.include = \"quic-\"\n";
        const auto parsed = require_parse_success(realistic_quic_text);
        const auto filter = require_compiled_filter(
            session_detail::make_effective_advanced_flow_filter_spec(parsed.document),
            fixture,
            fixture.default_settings
        );
        expect_indices_equal(evaluate_matching_indices(connections, filter), fixture_expected_indices(connections, {FixtureFlow::quic}));
        expect_round_trip_stable(parsed.document.configured_spec);
    }

    {
        session_detail::AdvancedFlowFilterDocument document {};
        auto& spec = document.configured_spec;
        spec.protocol_path.include.push_back(AdvancedFlowFilterProtocolPathPredicate {
            .match_kind = AdvancedFlowFilterProtocolPathMatchKind::contains_layer,
            .layers = {{.kind = ProtocolLayerKind::vlan, .identifier = ProtocolLayerIdentifier {
                .kind = ProtocolLayerIdentifierKind::vlan_vid,
                .value = 100U,
            }}},
        });
        spec.protocol_path.include.push_back(AdvancedFlowFilterProtocolPathPredicate {
            .match_kind = AdvancedFlowFilterProtocolPathMatchKind::path_prefix,
            .layers = {
                {.kind = ProtocolLayerKind::ethernet_ii},
                {.kind = ProtocolLayerKind::ipv4},
                {.kind = ProtocolLayerKind::udp},
                {.kind = ProtocolLayerKind::geneve, .identifier = ProtocolLayerIdentifier {
                    .kind = ProtocolLayerIdentifierKind::geneve_vni,
                    .value = 100U,
                }},
            },
        });
        spec.protocol_path.include.push_back(AdvancedFlowFilterProtocolPathPredicate {
            .match_kind = AdvancedFlowFilterProtocolPathMatchKind::exact_path,
            .layers = {
                {.kind = ProtocolLayerKind::ethernet_ii},
                {.kind = ProtocolLayerKind::ipv4},
                {.kind = ProtocolLayerKind::udp},
                {.kind = ProtocolLayerKind::gtpu, .identifier = ProtocolLayerIdentifier {
                    .kind = ProtocolLayerIdentifierKind::gtpu_teid,
                    .value = 0x01020304U,
                }},
                {.kind = ProtocolLayerKind::ipv4},
                {.kind = ProtocolLayerKind::tcp},
            },
        });
        spec.flow_protocol.include = {ProtocolId::tcp, ProtocolId::udp};
        spec.detected_protocol.include = {FlowProtocolHint::tls, FlowProtocolHint::quic};
        spec.tls_version.include = {TlsVersionHint::tls13};
        spec.quic_version.exclude = {QuicVersionHint::draft29};
        spec.ports.include = {
            {.scope = AdvancedFlowFilterPortScope::either_endpoint, .range = {.first = 443U, .last = 443U}},
            {.scope = AdvancedFlowFilterPortScope::endpoint_a, .range = {.first = 41000U, .last = 41000U}},
        };
        spec.aggregate.packet_count = AdvancedFlowFilterInclusiveRange<std::uint64_t> {.min = 1U, .max = 1000U};
        spec.aggregate.original_bytes = AdvancedFlowFilterInclusiveRange<std::uint64_t> {.min = 1536U, .max = 1048576U};
        spec.aggregate.captured_bytes = AdvancedFlowFilterInclusiveRange<std::uint64_t> {.min = 1024U, .max = 2147483648ULL};
        spec.time.duration_us = AdvancedFlowFilterInclusiveRange<std::uint64_t> {.min = 1000U, .max = 1000000U};
        spec.aggregate.fragmented_packet_count = AdvancedFlowFilterInclusiveRange<std::uint64_t> {.min = 0U, .max = 10U};
        spec.aggregate.truncated_packet_count = AdvancedFlowFilterInclusiveRange<std::uint64_t> {.min = 0U, .max = 10U};
        spec.aggregate.tcp_syn_count = AdvancedFlowFilterInclusiveRange<std::uint64_t> {.min = 0U, .max = 10U};
        spec.aggregate.tcp_fin_count = AdvancedFlowFilterInclusiveRange<std::uint64_t> {.min = 0U, .max = 10U};
        spec.aggregate.tcp_rst_count = AdvancedFlowFilterInclusiveRange<std::uint64_t> {.min = 0U, .max = 10U};
        spec.aggregate.max_original_packet_length = AdvancedFlowFilterInclusiveRange<std::uint32_t> {.min = 1500U, .max = 9000U};
        spec.aggregate.max_captured_packet_length = AdvancedFlowFilterInclusiveRange<std::uint32_t> {.min = 1024U, .max = 4096U};
        spec.directionality.include = {AdvancedFlowFilterDirectionality::bidirectional};
        spec.addresses.ipv4_include = {
            {
                .match_kind = session_detail::AdvancedFlowFilterAddressMatchKind::cidr,
                .scope = AdvancedFlowFilterEndpointScope::either_endpoint,
                .value = ipv4(10, 0, 0, 0),
                .prefix_length = 24U,
            },
        };
        spec.addresses.ipv6_exclude = {
            {
                .match_kind = session_detail::AdvancedFlowFilterAddressMatchKind::exact,
                .scope = AdvancedFlowFilterEndpointScope::endpoint_b,
                .value = ipv6({0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x32}),
                .prefix_length = 128U,
            },
        };
        spec.service.include = {
            {
                .kind = AdvancedFlowFilterServicePredicateKind::contains,
                .value = "example",
                .case_sensitivity = AdvancedFlowFilterStringCaseSensitivity::ascii_case_insensitive,
            },
            {
                .kind = AdvancedFlowFilterServicePredicateKind::starts_with,
                .value = "Alpha",
                .case_sensitivity = AdvancedFlowFilterStringCaseSensitivity::case_sensitive,
            },
        };

        const auto first_text = require_format_success(document);
        const auto reparsed = require_parse_success(first_text);
        const auto second_text = require_format_success(reparsed.document);
        PFL_EXPECT(first_text == second_text);
        PFL_EXPECT(first_text.find("format_version = 3\n") == 0U);
        PFL_EXPECT(first_text.find("protocol_path.prefix.include = EthernetII > IPv4 > UDP > Geneve(vni=100)\n") != std::string::npos);
        PFL_EXPECT(first_text.find("protocol_path.exact.include = EthernetII > IPv4 > UDP > GTP-U(teid=0x01020304) > IPv4 > TCP\n") != std::string::npos);
        PFL_EXPECT(first_text.find("ip.either.include = 10.0.0.0/24\n") != std::string::npos);
        PFL_EXPECT(first_text.find("flow_protocol.include = tcp\nflow_protocol.include = udp\n") != std::string::npos);
        PFL_EXPECT(reparsed.document == document);
    }

    {
        session_detail::AdvancedFlowFilterDocument document {};
        document.configured_spec.protocol_path.include.push_back(AdvancedFlowFilterProtocolPathPredicate {
            .match_kind = AdvancedFlowFilterProtocolPathMatchKind::contains_layer,
            .layers = {{
                .kind = ProtocolLayerKind::vlan,
                .identifier = ProtocolLayerIdentifier {
                    .kind = ProtocolLayerIdentifierKind::esp_spi,
                    .value = 1U,
                },
            }},
        });

        const auto formatted = session_detail::format_advanced_flow_filter_text(document);
        PFL_EXPECT(formatted.status == AdvancedFlowFilterTextFormatStatus::unrepresentable_spec);
        PFL_REQUIRE(formatted.issue.has_value());
        PFL_EXPECT(formatted.issue->category == "protocol_path");
    }

    {
        session_detail::AdvancedFlowFilterDocument document {};
        document.configured_spec.detected_protocol.include = {FlowProtocolHint::possible_tls};

        const auto formatted = session_detail::format_advanced_flow_filter_text(document);
        PFL_EXPECT(formatted.status == AdvancedFlowFilterTextFormatStatus::unrepresentable_spec);
        PFL_REQUIRE(formatted.issue.has_value());
        PFL_EXPECT(formatted.issue->category == "detected_protocol");
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.ports.include = {{
            .scope = AdvancedFlowFilterPortScope::either_endpoint,
            .range = {.first = 9000U, .last = 8000U},
        }};

        const auto formatted = session_detail::format_advanced_flow_filter_text(make_default_document(spec));
        PFL_EXPECT(formatted.status == AdvancedFlowFilterTextFormatStatus::unrepresentable_spec);
        PFL_REQUIRE(formatted.issue.has_value());
        PFL_EXPECT(formatted.issue->category == "ports");
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.ports.exclude = {{
            .scope = AdvancedFlowFilterPortScope::either_endpoint,
            .range = {.first = 9000U, .last = 8000U},
        }};

        const auto formatted = session_detail::format_advanced_flow_filter_text(make_default_document(spec));
        PFL_EXPECT(formatted.status == AdvancedFlowFilterTextFormatStatus::unrepresentable_spec);
        PFL_REQUIRE(formatted.issue.has_value());
        PFL_EXPECT(formatted.issue->category == "ports");
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.ports.include = {{
            .scope = AdvancedFlowFilterPortScope::endpoint_a,
            .range = {.first = 443U, .last = 443U},
        }};
        expect_round_trip_stable(spec);
    }

    {
        AdvancedFlowFilterSpec spec {};
        spec.ports.exclude = {{
            .scope = AdvancedFlowFilterPortScope::endpoint_b,
            .range = {.first = 8000U, .last = 9000U},
        }};
        expect_round_trip_stable(spec);
    }

    {
        const auto parsed = require_parse_success(
            "format_version = 3\n"
            "section.ports.enabled = false\n"
            "port.either.include = 443\n"
            "port.either.include = 8443\n"
        );
        PFL_EXPECT(parsed.document.section_states.ports == false);
        PFL_REQUIRE(parsed.document.configured_spec.ports.include.size() == 2U);
        PFL_EXPECT(parsed.document.configured_spec.ports.include[0].range.first == 443U);
        PFL_EXPECT(parsed.document.configured_spec.ports.include[1].range.first == 8443U);
        PFL_EXPECT(
            require_format_success(parsed.document) ==
            std::string(
                "format_version = 3\n"
                "section.ports.enabled = false\n"
                "port.either.include = 443\n"
                "port.either.include = 8443\n"
            )
        );
        const auto effective = session_detail::make_effective_advanced_flow_filter_spec(parsed.document);
        PFL_EXPECT(effective.ports == session_detail::AdvancedFlowFilterPortCriteria {});
    }

    {
        const auto parsed = require_parse_success(
            "format_version = 3\n"
            "section.protocol_path.enabled = false\n"
            "protocol_path.prefix.include = EthernetII > IPv4\n"
            "protocol_path.contains.include = VXLAN(vni=100)\n"
        );
        PFL_EXPECT(parsed.document.section_states.protocol_path == false);
        PFL_EXPECT(parsed.document.section_states.contains_layer == true);
        PFL_REQUIRE(parsed.document.configured_spec.protocol_path.include.size() == 2U);
        PFL_EXPECT(parsed.document.configured_spec.protocol_path.include[0].match_kind == AdvancedFlowFilterProtocolPathMatchKind::path_prefix);
        PFL_EXPECT(parsed.document.configured_spec.protocol_path.include[1].match_kind == AdvancedFlowFilterProtocolPathMatchKind::contains_layer);
        PFL_EXPECT(parsed.document == require_parse_success(require_format_success(parsed.document)).document);
    }

    {
        const auto parsed = require_parse_success(
            "format_version = 3\n"
            "section.contains_layer.enabled = false\n"
            "protocol_path.exact.include = EthernetII > IPv4 > TCP\n"
            "protocol_path.contains.exclude = GTP-U(teid=0x12345678)\n"
        );
        PFL_EXPECT(parsed.document.section_states.protocol_path == true);
        PFL_EXPECT(parsed.document.section_states.contains_layer == false);
        PFL_REQUIRE(parsed.document.configured_spec.protocol_path.include.size() == 1U);
        PFL_REQUIRE(parsed.document.configured_spec.protocol_path.exclude.size() == 1U);
        PFL_EXPECT(parsed.document == require_parse_success(require_format_success(parsed.document)).document);
    }

    {
        const auto parsed = require_parse_success(
            "format_version = 3\n"
            "section.time.enabled = false\n"
            "packet_count.min = 10\n"
            "packet_count.max = 20\n"
            "captured_bytes.min = 1KiB\n"
            "time.duration.max = 5s\n"
        );
        PFL_EXPECT(parsed.document.section_states.time == false);
        PFL_REQUIRE(parsed.document.configured_spec.aggregate.packet_count.has_value());
        PFL_EXPECT(parsed.document.configured_spec.aggregate.packet_count->min == 10U);
        PFL_EXPECT(parsed.document.configured_spec.aggregate.packet_count->max == 20U);
        PFL_REQUIRE(parsed.document.configured_spec.aggregate.captured_bytes.has_value());
        PFL_EXPECT(parsed.document.configured_spec.aggregate.captured_bytes->min == 1024U);
        PFL_REQUIRE(parsed.document.configured_spec.time.duration_us.has_value());
        PFL_EXPECT(parsed.document.configured_spec.time.duration_us->max == 5000000U);
        PFL_EXPECT(parsed.document == require_parse_success(require_format_success(parsed.document)).document);
    }

    {
        const auto parsed = require_parse_success(
            "format_version = 3\n"
            "section.ip_addresses.enabled = false\n"
            "section.service.enabled = false\n"
            "ip.either.include = 10.0.0.0/8\n"
            "service.contains.ci.include = \"example\"\n"
            "flow_protocol.include = tcp\n"
        );
        PFL_EXPECT(parsed.document.section_states.ip_addresses == false);
        PFL_EXPECT(parsed.document.section_states.service == false);
        PFL_REQUIRE(parsed.document.configured_spec.addresses.ipv4_include.size() == 1U);
        PFL_REQUIRE(parsed.document.configured_spec.service.include.size() == 1U);
        const auto formatted = require_format_success(parsed.document);
        PFL_EXPECT(formatted.find(
            "section.ip_addresses.enabled = false\n"
            "section.service.enabled = false\n"
        ) != std::string::npos);
        PFL_EXPECT(parsed.document == require_parse_success(formatted).document);
    }

    {
        const auto parsed = require_parse_success(
            "format_version = 3\n"
            "section.address_family.enabled = false\n"
            "address_family.include = ipv6\n"
        );
        PFL_EXPECT(parsed.document.section_states.address_family == false);
        PFL_EXPECT(parsed.document.configured_spec.address_family.include == std::vector<FlowAddressFamily> {FlowAddressFamily::ipv6});
        const auto effective = session_detail::make_effective_advanced_flow_filter_spec(parsed.document);
        PFL_EXPECT(effective.address_family == session_detail::AdvancedFlowFilterAddressFamilyCriteria {});
        PFL_EXPECT(parsed.document == require_parse_success(require_format_success(parsed.document)).document);
    }

    {
        session_detail::AdvancedFlowFilterDocument document {};
        document.section_states.service = false;
        document.section_states.ports = false;
        document.section_states.address_family = false;
        document.configured_spec.service.include = {
            {
                .kind = AdvancedFlowFilterServicePredicateKind::contains,
                .value = "example",
                .case_sensitivity = AdvancedFlowFilterStringCaseSensitivity::ascii_case_insensitive,
            },
        };
        document.configured_spec.ports.include = {
            {.scope = AdvancedFlowFilterPortScope::either_endpoint, .range = {.first = 443U, .last = 443U}},
        };
        document.configured_spec.address_family.include = {FlowAddressFamily::ipv4};
        const auto text = require_format_success(document);
        PFL_EXPECT(
            text.find(
                "section.address_family.enabled = false\n"
                "section.ports.enabled = false\n"
                "section.service.enabled = false\n"
            ) == std::string("format_version = 3\n").size()
        );
        PFL_EXPECT(document == require_parse_success(text).document);
    }
}

void run_metadata_only_evaluation_tests() {
    ScopedTestContext context {"advanced_flow_filter/metadata_only"};

    {
        CaptureSession session {};
        auto& state = session.state();
        const auto path_id = state.protocol_path_registry.intern(ProtocolPath {
            {LayerKey::ethernet_ii(), LayerKey::ipv4(), LayerKey::tcp()}
        });

        const FlowKeyV4 key {
            .src_addr = ipv4(192, 0, 2, 10),
            .dst_addr = ipv4(198, 51, 100, 10),
            .src_port = 50000,
            .dst_port = 443,
            .protocol = ProtocolId::tcp,
        };

        auto& connection = state.ipv4_connections.get_or_create(make_connection_key(key));
        connection = make_ipv4_connection(
            key,
            std::nullopt,
            path_id,
            25U,
            0U,
            2500U,
            0U,
            2048U,
            1000U,
            5000U,
            FlowProtocolHint::unknown,
            "byte-free.example",
            0U,
            0U,
            1U,
            0U,
            0U,
            512U,
            480U
        );
        connection.flow_a.packets.clear();
        connection.flow_b.packets.clear();

        const auto connections = session_detail::list_connections(state);
        PFL_REQUIRE(connections.size() == 1U);

        AdvancedFlowFilterSpec spec {};
        spec.aggregate.captured_bytes = AdvancedFlowFilterInclusiveRange<std::uint64_t> {.min = 2048U, .max = 2048U};
        spec.time.duration_us = AdvancedFlowFilterInclusiveRange<std::uint64_t> {.min = 4000U, .max = 4000U};
        spec.service.include = {
            {
                .kind = AdvancedFlowFilterServicePredicateKind::contains,
                .value = "BYTE-FREE",
                .case_sensitivity = AdvancedFlowFilterStringCaseSensitivity::ascii_case_insensitive,
            },
        };

        const auto compile_result =
            session_detail::compile_advanced_flow_filter(spec, state.protocol_path_registry, AnalysisSettings {});
        PFL_REQUIRE(compile_result.status == AdvancedFlowFilterCompileStatus::ok);

        const auto result = session_detail::evaluate_advanced_flow_filter(connections, compile_result.filter);
        PFL_REQUIRE(result.status == AdvancedFlowFilterEvaluationStatus::ok);
        expect_indices_equal(result.matching_flow_indices, {0U});
    }

    {
        CaptureSession session {};
        auto& state = session.state();
        const auto path_id = state.protocol_path_registry.intern(ProtocolPath {
            {LayerKey::ethernet_ii(), LayerKey::ipv4(), LayerKey::tcp()}
        });

        const FlowKeyV4 key {
            .src_addr = ipv4(192, 0, 2, 20),
            .dst_addr = ipv4(198, 51, 100, 20),
            .src_port = 50001,
            .dst_port = 443,
            .protocol = ProtocolId::tcp,
        };

        auto& connection = state.ipv4_connections.get_or_create(make_connection_key(key));
        connection = make_ipv4_connection(
            key,
            std::nullopt,
            path_id,
            1U,
            0U,
            128U,
            0U,
            128U,
            7000U,
            7000U,
            FlowProtocolHint::unknown,
            "single-packet.example",
            0U,
            0U,
            0U,
            0U,
            0U,
            128U,
            128U
        );
        connection.flow_a.packets.clear();
        connection.flow_b.packets.clear();

        AdvancedFlowFilterSpec spec {};
        spec.time.duration_us = AdvancedFlowFilterInclusiveRange<std::uint64_t> {.min = 0U, .max = 0U};
        expect_indices_equal(
            evaluate_matching_indices_for_session(session, spec),
            {0U}
        );
    }

    {
        CaptureSession session {};
        auto& state = session.state();
        const auto path_id = state.protocol_path_registry.intern(ProtocolPath {
            {LayerKey::ethernet_ii(), LayerKey::ipv4(), LayerKey::tcp()}
        });

        const FlowKeyV4 key {
            .src_addr = ipv4(192, 0, 2, 30),
            .dst_addr = ipv4(198, 51, 100, 30),
            .src_port = 50002,
            .dst_port = 443,
            .protocol = ProtocolId::tcp,
        };

        auto& connection = state.ipv4_connections.get_or_create(make_connection_key(key));
        connection = make_ipv4_connection(
            key,
            std::nullopt,
            path_id,
            2U,
            0U,
            256U,
            0U,
            256U,
            1000U,
            5000U,
            FlowProtocolHint::unknown,
            "out-of-order.example",
            0U,
            0U,
            0U,
            0U,
            0U,
            128U,
            128U
        );
        connection.flow_a.packets = {
            PacketRef {.packet_index = 0U, .ts_sec = 9U, .ts_usec = 0U},
            PacketRef {.packet_index = 1U, .ts_sec = 0U, .ts_usec = 100U},
        };

        PFL_EXPECT(connection.aggregate_stats.first_timestamp_us == 1000U);
        PFL_EXPECT(connection.aggregate_stats.last_timestamp_us == 5000U);

        AdvancedFlowFilterSpec spec {};
        spec.time.start_us = AdvancedFlowFilterInclusiveRange<std::uint64_t> {.min = 1000U, .max = 1000U};
        spec.time.end_us = AdvancedFlowFilterInclusiveRange<std::uint64_t> {.min = 5000U, .max = 5000U};
        expect_indices_equal(
            evaluate_matching_indices_for_session(session, spec),
            {0U}
        );
    }
}

void run_frontend_text_query_tests() {
    ScopedTestContext context {"advanced_flow_filter/frontend_text_query"};

    const auto capture_path = write_temp_capture_file(
        "pfl_advanced_flow_filter_frontend_query.pcap",
        make_classic_pcap({
            {100U, make_ethernet_ipv4_tcp_packet(ipv4(10, 94, 0, 1), ipv4(10, 94, 0, 2), 51001, 80)},
            {200U, make_ethernet_ipv4_udp_packet(ipv4(10, 94, 0, 3), ipv4(10, 94, 0, 4), 53000, 53)},
            {300U, make_ethernet_ipv6_udp_with_hop_by_hop_packet(
                ipv6({0x20, 0x01, 0x0d, 0xb8, 0x00, 0x94, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01}),
                ipv6({0x20, 0x01, 0x0d, 0xb8, 0x00, 0x94, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02}),
                54000,
                443
            )},
        })
    );

    FrontendSessionAdapter adapter {};
    PFL_REQUIRE(adapter.open_capture(capture_path).opened);

    const auto baseline = adapter.query_flows(session_detail::FlowQuery {});
    const auto flows = adapter.get_flows();
    const auto require_frontend_flow_index = [&](const std::string_view endpoint_a, const std::string_view endpoint_b) {
        const auto flow = std::find_if(flows.begin(), flows.end(), [&](const auto& row) {
            return row.endpoint_a == endpoint_a && row.endpoint_b == endpoint_b;
        });
        PFL_REQUIRE(flow != flows.end());
        return flow->flow_index;
    };
    const auto ordered_frontend_indices = [&](std::initializer_list<std::size_t> indices) {
        std::vector<std::size_t> ordered {};
        ordered.reserve(indices.size());
        for (const auto flow_index : baseline.ordered_flow_indices) {
            if (std::find(indices.begin(), indices.end(), flow_index) != indices.end()) {
                ordered.push_back(flow_index);
            }
        }
        return ordered;
    };
    const auto tcp_flow_index = require_frontend_flow_index("10.94.0.1:51001", "10.94.0.2:80");
    const auto udp_flow_index = require_frontend_flow_index("10.94.0.3:53000", "10.94.0.4:53");
    const auto ipv6_udp_flow_index = require_frontend_flow_index(
        "[2001:0db8:0094:0000:0000:0000:0000:0001]:54000",
        "[2001:0db8:0094:0000:0000:0000:0000:0002]:443"
    );
    const auto empty = adapter.query_advanced_flows_text("format_version = 3\n", std::nullopt, std::nullopt, std::nullopt);
    PFL_EXPECT(empty.status == FrontendAdvancedFlowQueryStatus::ok);
    PFL_EXPECT(empty.parse_status == AdvancedFlowFilterTextParseStatus::ok);
    PFL_EXPECT(!empty.parse_issue.has_value());
    PFL_EXPECT(empty.compile_status == AdvancedFlowFilterCompileStatus::ok);
    PFL_EXPECT(!empty.compile_issue.has_value());
    PFL_EXPECT(empty.configured_rule_count == 0U);
    PFL_EXPECT(empty.active_rule_count == 0U);
    PFL_EXPECT(empty.result_count_before_limit == baseline.result_count_before_limit);
    expect_indices_equal(empty.ordered_flow_indices, baseline.ordered_flow_indices);

    {
        const std::string text =
            "format_version = 3\n"
            "flow_protocol.include = udp\n";
        const auto effective = session_detail::make_effective_advanced_flow_filter_spec(require_parse_success(text).document);
        const auto direct = adapter.query_advanced_flows(effective, std::nullopt, std::nullopt, std::nullopt);
        const auto from_text = adapter.query_advanced_flows_text(text, std::nullopt, std::nullopt, std::nullopt);
        PFL_EXPECT(direct.status == FrontendAdvancedFlowQueryStatus::ok);
        PFL_EXPECT(from_text.status == FrontendAdvancedFlowQueryStatus::ok);
        PFL_EXPECT(from_text.configured_rule_count == 1U);
        PFL_EXPECT(from_text.active_rule_count == 1U);
        PFL_EXPECT(from_text.result_count_before_limit == direct.result_count_before_limit);
        expect_indices_equal(from_text.ordered_flow_indices, ordered_frontend_indices({udp_flow_index, ipv6_udp_flow_index}));
        expect_indices_equal(complement_indices(baseline.ordered_flow_indices, from_text.ordered_flow_indices), {tcp_flow_index});
        expect_indices_equal(from_text.ordered_flow_indices, direct.ordered_flow_indices);
    }

    {
        const std::string text =
            "format_version = 3\n"
            "section.flow_protocol.enabled = false\n"
            "flow_protocol.include = udp\n";
        const auto from_text = adapter.query_advanced_flows_text(text, std::nullopt, std::nullopt, std::nullopt);
        PFL_EXPECT(from_text.status == FrontendAdvancedFlowQueryStatus::ok);
        PFL_EXPECT(from_text.configured_rule_count == 1U);
        PFL_EXPECT(from_text.active_rule_count == 0U);
        expect_indices_equal(from_text.ordered_flow_indices, baseline.ordered_flow_indices);
    }

    {
        const std::string text =
            "format_version = 3\n"
            "flow_protocol.include = udp\n";
        const auto effective = session_detail::make_effective_advanced_flow_filter_spec(require_parse_success(text).document);
        const auto candidate_flow_indices = ordered_frontend_indices({tcp_flow_index, udp_flow_index});
        const auto direct = adapter.query_advanced_flows(effective, candidate_flow_indices, std::nullopt, std::nullopt);
        const auto from_text = adapter.query_advanced_flows_text(text, candidate_flow_indices, std::nullopt, std::nullopt);
        PFL_EXPECT(direct.status == FrontendAdvancedFlowQueryStatus::ok);
        PFL_EXPECT(from_text.status == FrontendAdvancedFlowQueryStatus::ok);
        expect_indices_equal(from_text.ordered_flow_indices, ordered_frontend_indices({udp_flow_index}));
        expect_indices_equal(complement_indices(candidate_flow_indices, from_text.ordered_flow_indices), {tcp_flow_index});
        expect_indices_equal(from_text.ordered_flow_indices, direct.ordered_flow_indices);
        PFL_EXPECT(from_text.result_count_before_limit == direct.result_count_before_limit);
    }

    {
        const auto malformed = adapter.query_advanced_flows_text(
            "format_version = 3\nflow_protocol.include = tcpish\n",
            std::nullopt,
            std::nullopt,
            std::nullopt
        );
        PFL_EXPECT(malformed.status == FrontendAdvancedFlowQueryStatus::invalid_filter_text);
        PFL_EXPECT(malformed.parse_status == AdvancedFlowFilterTextParseStatus::invalid_enum_token);
        PFL_REQUIRE(malformed.parse_issue.has_value());
        PFL_EXPECT(malformed.parse_issue->line == 2U);
        PFL_EXPECT(malformed.parse_issue->key == "flow_protocol.include");
        PFL_EXPECT(malformed.parse_issue->token == "tcpish");
        PFL_EXPECT(!malformed.parse_issue->message.empty());
    }

    {
        const auto unsupported = adapter.query_advanced_flows_text(
            "format_version = 1\n",
            std::nullopt,
            std::nullopt,
            std::nullopt
        );
        PFL_EXPECT(unsupported.status == FrontendAdvancedFlowQueryStatus::invalid_filter_text);
        PFL_EXPECT(unsupported.parse_status == AdvancedFlowFilterTextParseStatus::unsupported_format_version);
        PFL_REQUIRE(unsupported.parse_issue.has_value());
        PFL_EXPECT(unsupported.parse_issue->line == 1U);
    }
}

void run_non_terminal_ip_text_filter_tests() {
    ScopedTestContext context {"advanced_flow_filter/non_terminal_ip_text"};

    {
        const auto parsed = require_parse_success(
            "format_version = 3\n"
            "section.non_terminal_ip.enabled = false\n"
            "non_terminal_ip.outer.include = 192.0.2.60\n"
            "non_terminal_ip.intermediate.include = 10.60.0.0/24\n"
            "non_terminal_ip.any.exclude = 2001:db8:60::/64\n"
        );
        PFL_EXPECT(session_detail::count_configured_advanced_flow_filter_atomic_rules(parsed.document) == 3U);
        PFL_EXPECT(session_detail::count_active_advanced_flow_filter_atomic_rules(parsed.document) == 0U);
        PFL_EXPECT(
            require_format_success(parsed.document) ==
            std::string(
                "format_version = 3\n"
                "section.non_terminal_ip.enabled = false\n"
                "non_terminal_ip.outer.include = 192.0.2.60\n"
                "non_terminal_ip.intermediate.include = 10.60.0.0/24\n"
                "non_terminal_ip.any.exclude = 2001:0db8:0060:0000:0000:0000:0000:0000/64\n"
            )
        );
        PFL_EXPECT(parsed.document == require_parse_success(require_format_success(parsed.document)).document);
    }

    {
        const auto parsed = require_parse_success(
            "format_version = 3\n"
            "section.non_terminal_ip.enabled = true\n"
            "non_terminal_ip.outer.include = 2001:db8:60::1\n"
            "non_terminal_ip.any.include = 192.0.2.0/24\n"
        );
        PFL_EXPECT(session_detail::count_configured_advanced_flow_filter_atomic_rules(parsed.document) == 2U);
        PFL_EXPECT(session_detail::count_active_advanced_flow_filter_atomic_rules(parsed.document) == 2U);
        PFL_EXPECT(
            require_format_success(parsed.document) ==
            std::string(
                "format_version = 3\n"
                "non_terminal_ip.outer.include = 2001:0db8:0060:0000:0000:0000:0000:0001\n"
                "non_terminal_ip.any.include = 192.0.2.0/24\n"
            )
        );
    }

    {
        const auto invalid_scope = static_cast<AdvancedFlowFilterNonTerminalIpScope>(3);
        const auto expect_invalid_scope = [](const session_detail::AdvancedFlowFilterDocument& document) {
            const auto formatted = session_detail::format_advanced_flow_filter_text(document);
            PFL_EXPECT(formatted.status == AdvancedFlowFilterTextFormatStatus::unrepresentable_spec);
            PFL_EXPECT(formatted.text.empty());
            PFL_REQUIRE(formatted.issue.has_value());
            PFL_EXPECT(formatted.issue->category == "non_terminal_ip");
        };
        session_detail::AdvancedFlowFilterDocument document {};
        document.configured_spec.non_terminal_ip.ipv4_include.push_back({
            .scope = invalid_scope, .value = ipv4(192, 0, 2, 60),
        });
        expect_invalid_scope(document);
        document.configured_spec.non_terminal_ip.ipv4_include.clear();
        document.configured_spec.non_terminal_ip.ipv4_exclude.push_back({
            .scope = invalid_scope, .value = ipv4(192, 0, 2, 60),
        });
        expect_invalid_scope(document);
        document.configured_spec.non_terminal_ip.ipv4_exclude.clear();
        document.configured_spec.non_terminal_ip.ipv6_include.push_back({.scope = invalid_scope});
        expect_invalid_scope(document);
        document.configured_spec.non_terminal_ip.ipv6_include.clear();
        document.configured_spec.non_terminal_ip.ipv6_exclude.push_back({.scope = invalid_scope});
        expect_invalid_scope(document);
    }

    expect_parse_status(
        "format_version = 3\n"
        "section.non_terminal_ip.enabled = maybe\n",
        AdvancedFlowFilterTextParseStatus::invalid_value
    );
    expect_parse_status(
        "format_version = 3\n"
        "section.non_terminal_ip.enabled = false\n"
        "section.non_terminal_ip.enabled = true\n",
        AdvancedFlowFilterTextParseStatus::duplicate_scalar_key
    );
    expect_parse_status(
        "format_version = 3\n"
        "non_terminal_ip.outer.include = 300.1.2.3\n",
        AdvancedFlowFilterTextParseStatus::invalid_ip_address
    );
    expect_parse_status(
        "format_version = 3\n"
        "non_terminal_ip.any.include = 2001:::1\n",
        AdvancedFlowFilterTextParseStatus::invalid_ip_address
    );
    expect_parse_status(
        "format_version = 3\n"
        "non_terminal_ip.source.include = 192.0.2.60\n",
        AdvancedFlowFilterTextParseStatus::unknown_key
    );
}

void run_non_terminal_ip_frontend_query_tests() {
    ScopedTestContext context {"advanced_flow_filter/non_terminal_ip_frontend_query"};

    const auto expect_query_matches_baseline = [](
        FrontendSessionAdapter& adapter,
        const std::string_view filter_text,
        const std::size_t configured_rule_count,
        const std::size_t active_rule_count
    ) {
        const auto baseline = adapter.query_flows(session_detail::FlowQuery {});
        const auto result = adapter.query_advanced_flows_text(filter_text, std::nullopt, std::nullopt, std::nullopt);
        PFL_EXPECT(result.status == FrontendAdvancedFlowQueryStatus::ok);
        PFL_EXPECT(result.parse_status == AdvancedFlowFilterTextParseStatus::ok);
        PFL_EXPECT(result.configured_rule_count == configured_rule_count);
        PFL_EXPECT(result.active_rule_count == active_rule_count);
        PFL_EXPECT(result.result_count_before_limit == baseline.result_count_before_limit);
        expect_indices_equal(result.ordered_flow_indices, baseline.ordered_flow_indices);
    };

    const auto expect_query_matches_no_flows = [](
        FrontendSessionAdapter& adapter,
        const std::string_view filter_text
    ) {
        const auto result = adapter.query_advanced_flows_text(filter_text, std::nullopt, std::nullopt, std::nullopt);
        PFL_EXPECT(result.status == FrontendAdvancedFlowQueryStatus::ok);
        PFL_EXPECT(result.parse_status == AdvancedFlowFilterTextParseStatus::ok);
        PFL_EXPECT(result.result_count_before_limit == 0U);
        PFL_EXPECT(result.ordered_flow_indices.empty());
    };

    {
        FrontendSessionAdapter adapter {};
        PFL_REQUIRE(adapter.open_capture(fixture_path("parsing/ip_encapsulation/12_nested_ipv4_in_ipv4_in_ipv4_udp.pcap")).opened);

        expect_query_matches_baseline(
            adapter,
            "format_version = 3\n"
            "non_terminal_ip.outer.include = 192.0.2.60\n",
            1U,
            1U
        );
        expect_query_matches_baseline(
            adapter,
            "format_version = 3\n"
            "non_terminal_ip.intermediate.include = 10.60.0.10\n",
            1U,
            1U
        );
        expect_query_matches_baseline(
            adapter,
            "format_version = 3\n"
            "non_terminal_ip.any.include = 10.60.0.20\n",
            1U,
            1U
        );
        expect_query_matches_baseline(
            adapter,
            "format_version = 3\n"
            "non_terminal_ip.outer.include = 192.0.2.60\n"
            "non_terminal_ip.intermediate.include = 203.0.113.60\n",
            2U,
            2U
        );
        expect_query_matches_no_flows(
            adapter,
            "format_version = 3\n"
            "non_terminal_ip.outer.include = 203.0.113.60\n"
        );
        expect_query_matches_no_flows(
            adapter,
            "format_version = 3\n"
            "non_terminal_ip.outer.include = 192.0.2.60\n"
            "non_terminal_ip.any.exclude = 10.60.0.10\n"
        );
        expect_query_matches_baseline(
            adapter,
            "format_version = 3\n"
            "section.non_terminal_ip.enabled = false\n"
            "non_terminal_ip.outer.include = 203.0.113.60\n",
            1U,
            0U
        );
    }

    {
        FrontendSessionAdapter adapter {};
        PFL_REQUIRE(adapter.open_capture(fixture_path("parsing/gtpu/26_gtpu_outer_ipv6_inner_ipv6_udp.pcap")).opened);

        expect_query_matches_baseline(
            adapter,
            "format_version = 3\n"
            "non_terminal_ip.outer.include = 2001:db8:60:1::1\n",
            1U,
            1U
        );
        expect_query_matches_baseline(
            adapter,
            "format_version = 3\n"
            "non_terminal_ip.outer.include = 2001:db8:60:1::/64\n",
            1U,
            1U
        );
        expect_query_matches_no_flows(
            adapter,
            "format_version = 3\n"
            "non_terminal_ip.intermediate.include = 2001:db8:60:1::1\n"
        );
    }
}

void run_non_terminal_ip_index_roundtrip_tests() {
    ScopedTestContext context {"advanced_flow_filter/non_terminal_ip_index_roundtrip"};

    const auto filter_text =
        "format_version = 3\n"
        "non_terminal_ip.outer.include = 192.0.2.60\n";
    const auto parsed = require_parse_success(filter_text);
    const auto effective = session_detail::make_effective_advanced_flow_filter_spec(parsed.document);
    const auto capture_path = fixture_path("parsing/ip_encapsulation/12_nested_ipv4_in_ipv4_in_ipv4_udp.pcap");
    const auto index_path = std::filesystem::temp_directory_path() / "pfl_advanced_flow_filter_non_terminal_ip_roundtrip.idx";

    CaptureSession raw_session {};
    PFL_REQUIRE(raw_session.open_capture(capture_path));
    const auto raw_result = raw_session.query_advanced_flows(effective);
    PFL_REQUIRE(raw_result.status == AdvancedFlowQueryStatus::ok);
    PFL_REQUIRE(!raw_result.ordered_flow_indices.empty());
    PFL_REQUIRE(raw_session.save_index(index_path));

    CaptureSession loaded_session {};
    PFL_REQUIRE(loaded_session.load_index(index_path));
    const auto loaded_result = loaded_session.query_advanced_flows(effective);
    PFL_REQUIRE(loaded_result.status == AdvancedFlowQueryStatus::ok);
    expect_indices_equal(loaded_result.ordered_flow_indices, raw_result.ordered_flow_indices);
    PFL_EXPECT(loaded_result.result_count_before_limit == raw_result.result_count_before_limit);
}

void run_non_terminal_ip_import_settings_tests() {
    ScopedTestContext context {"advanced_flow_filter/non_terminal_ip_import_settings"};

    const auto parsed = require_parse_success(
        "format_version = 3\n"
        "non_terminal_ip.outer.include = 192.0.2.60\n"
    );
    const auto effective = session_detail::make_effective_advanced_flow_filter_spec(parsed.document);

    CaptureSession ignored_context_session {};
    PFL_REQUIRE(ignored_context_session.open_capture(
        fixture_path("parsing/ip_encapsulation/12_nested_ipv4_in_ipv4_in_ipv4_udp.pcap"),
        CaptureImportOptions {
            .settings = AnalysisSettings {.ignore_non_terminal_ip_endpoints_when_grouping_flows = true},
        }
    ));
    PFL_EXPECT(ignored_context_session.flow_grouping_ignores_non_terminal_ip_endpoints());

    const auto result = ignored_context_session.query_advanced_flows(effective);
    PFL_EXPECT(result.status == AdvancedFlowQueryStatus::non_terminal_ip_metadata_unavailable);
    PFL_EXPECT(result.compile_status == AdvancedFlowFilterCompileStatus::ok);
    PFL_EXPECT(result.ordered_flow_indices.empty());

    const auto compiled = session_detail::compile_advanced_flow_filter(
        effective, ignored_context_session.state().protocol_path_registry, AnalysisSettings {});
    PFL_REQUIRE(compiled.status == AdvancedFlowFilterCompileStatus::ok);
    const session_detail::AdvancedFlowFilterEvaluationContext discarded_context {
        .non_terminal_ip_context_registry = &ignored_context_session.state().non_terminal_ip_context_registry,
        .non_terminal_ip_metadata =
            session_detail::AdvancedFlowFilterNonTerminalIpMetadataAvailability::discarded_at_import,
    };
    const std::span<const session_detail::CanonicalFlowMetadata> empty_flows {};
    const std::vector<std::size_t> empty_candidates {};
    const auto empty_candidate_result = session_detail::evaluate_advanced_flow_filter(
        empty_flows, compiled.filter, std::span<const std::size_t>(empty_candidates), discarded_context);
    PFL_EXPECT(empty_candidate_result.status == AdvancedFlowFilterEvaluationStatus::non_terminal_ip_metadata_unavailable);
    const auto empty_flows_result = session_detail::evaluate_advanced_flow_filter(
        empty_flows, compiled.filter, std::nullopt, discarded_context);
    PFL_EXPECT(empty_flows_result.status == AdvancedFlowFilterEvaluationStatus::non_terminal_ip_metadata_unavailable);

    const std::vector<std::size_t> invalid_candidates {0U};
    const auto invalid_candidate_result = session_detail::evaluate_advanced_flow_filter(
        empty_flows, compiled.filter, std::span<const std::size_t>(invalid_candidates), discarded_context);
    PFL_EXPECT(invalid_candidate_result.status == AdvancedFlowFilterEvaluationStatus::invalid_candidate_index);
    PFL_EXPECT(invalid_candidate_result.invalid_candidate_index == 0U);

    const auto missing_registry_result = session_detail::evaluate_advanced_flow_filter(
        empty_flows, compiled.filter, std::span<const std::size_t>(empty_candidates));
    PFL_EXPECT(missing_registry_result.status == AdvancedFlowFilterEvaluationStatus::missing_non_terminal_ip_context);

    const auto mismatched_parsed = require_parse_success(
        "format_version = 3\n"
        "ip.either.include = 203.0.113.99\n"
        "non_terminal_ip.outer.include = 192.0.2.60\n"
    );
    const auto mismatched_effective = session_detail::make_effective_advanced_flow_filter_spec(mismatched_parsed.document);
    const auto mismatched_result = ignored_context_session.query_advanced_flows(mismatched_effective);
    PFL_EXPECT(mismatched_result.status == AdvancedFlowQueryStatus::non_terminal_ip_metadata_unavailable);

    const auto disabled_parsed = require_parse_success(
        "format_version = 3\n"
        "section.non_terminal_ip.enabled = false\n"
        "non_terminal_ip.outer.include = 192.0.2.60\n"
    );
    const auto disabled_effective = session_detail::make_effective_advanced_flow_filter_spec(disabled_parsed.document);
    const auto disabled_result = ignored_context_session.query_advanced_flows(disabled_effective);
    PFL_EXPECT(disabled_result.status == AdvancedFlowQueryStatus::ok);
}

void run_frontend_structured_document_tests() {
    ScopedTestContext context {"advanced_flow_filter/frontend_structured_document"};

    const auto capture_path = write_temp_capture_file(
        "pfl_advanced_flow_filter_structured_document.pcap",
        make_classic_pcap({
            {100U, make_ethernet_ipv4_tcp_packet(ipv4(10, 95, 0, 1), ipv4(10, 95, 0, 2), 51001, 80)},
            {200U, make_ethernet_ipv4_udp_packet(ipv4(10, 95, 0, 3), ipv4(10, 95, 0, 4), 53000, 53)},
            {300U, make_ethernet_ipv6_udp_with_hop_by_hop_packet(
                ipv6({0x20, 0x01, 0x0d, 0xb8, 0x00, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01}),
                ipv6({0x20, 0x01, 0x0d, 0xb8, 0x00, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02}),
                54000,
                443
            )},
        })
    );

    FrontendSessionAdapter adapter {};
    PFL_REQUIRE(adapter.open_capture(capture_path).opened);

    const auto baseline = adapter.query_flows(session_detail::FlowQuery {});
    const auto empty = adapter.parse_advanced_flow_filter_structured_document("format_version = 3\n");
    PFL_EXPECT(empty.status == FrontendAdvancedFlowFilterStructuredDocumentStatus::ok);
    PFL_REQUIRE(empty.document.has_value());
    PFL_EXPECT(empty.document->canonical_text == "format_version = 3\n");
    PFL_EXPECT(empty.option_catalog.address_family.size() == 2U);
    PFL_EXPECT(empty.option_catalog.flow_protocol.size() == 9U);
    PFL_EXPECT(empty.option_catalog.detected_protocol.size() == 20U);
    const auto mqtt_detected_option_count = std::count_if(
        empty.option_catalog.detected_protocol.begin(),
        empty.option_catalog.detected_protocol.end(),
        [](const auto& option) {
            return option.stable_id == "mqtt";
        }
    );
    PFL_EXPECT(mqtt_detected_option_count == 1U);
    const auto mqtt_detected_option = std::find_if(
        empty.option_catalog.detected_protocol.begin(),
        empty.option_catalog.detected_protocol.end(),
        [](const auto& option) {
            return option.stable_id == "mqtt";
        }
    );
    PFL_REQUIRE(mqtt_detected_option != empty.option_catalog.detected_protocol.end());
    PFL_EXPECT(mqtt_detected_option->label == "MQTT");
    const auto amqp_detected_option = std::find_if(
        empty.option_catalog.detected_protocol.begin(),
        empty.option_catalog.detected_protocol.end(),
        [](const auto& option) {
            return option.stable_id == "amqp";
        }
    );
    PFL_REQUIRE(amqp_detected_option != empty.option_catalog.detected_protocol.end());
    PFL_EXPECT(amqp_detected_option->label == "AMQP");
    const auto ntp_detected_option = std::find_if(
        empty.option_catalog.detected_protocol.begin(),
        empty.option_catalog.detected_protocol.end(),
        [](const auto& option) {
            return option.stable_id == "ntp";
        }
    );
    PFL_REQUIRE(ntp_detected_option != empty.option_catalog.detected_protocol.end());
    PFL_EXPECT(ntp_detected_option->label == "NTP");
    PFL_EXPECT(empty.option_catalog.tls_version.size() == 3U);
    PFL_EXPECT(empty.option_catalog.quic_version.size() == 4U);
    PFL_EXPECT(empty.option_catalog.directionality.size() == 2U);
    PFL_EXPECT(empty.option_catalog.traffic_distribution.size() == 3U);
    PFL_EXPECT(empty.option_catalog.endpoint_scope.size() == 3U);
    PFL_EXPECT(empty.option_catalog.non_terminal_ip_scope.size() == 3U);
    PFL_EXPECT(empty.option_catalog.protocol_path_selector_mode.size() == 3U);
    PFL_EXPECT(empty.option_catalog.contains_layer_identifier_mode.size() == 2U);
    PFL_EXPECT(empty.option_catalog.contains_layer_kind.size() == 9U);
    PFL_EXPECT(empty.option_catalog.protocol_path_selector_mode[0].stable_id == "kind");
    PFL_EXPECT(empty.option_catalog.protocol_path_selector_mode[1].stable_id == "identity");
    PFL_EXPECT(empty.option_catalog.protocol_path_selector_mode[2].stable_id == "terminal");
    PFL_EXPECT(empty.option_catalog.contains_layer_identifier_mode[0].stable_id == "any");
    PFL_EXPECT(empty.option_catalog.contains_layer_identifier_mode[1].stable_id == "exact");
    PFL_EXPECT(empty.option_catalog.contains_layer_kind[0].stable_id == "vlan");
    PFL_EXPECT(empty.option_catalog.contains_layer_kind[0].preferred_input_format_id == "decimal");
    PFL_EXPECT(empty.option_catalog.contains_layer_kind[2].stable_id == "pbb");
    PFL_EXPECT(empty.option_catalog.contains_layer_kind[2].preferred_input_format_id == "hexadecimal");
    PFL_EXPECT(empty.option_catalog.contains_layer_kind[5].stable_id == "gtpu");
    PFL_EXPECT(empty.option_catalog.contains_layer_kind[5].preferred_input_format_id == "hexadecimal");
    PFL_EXPECT(empty.option_catalog.non_terminal_ip_scope[0].stable_id == "outer");
    PFL_EXPECT(empty.option_catalog.non_terminal_ip_scope[0].label == "Outer");
    PFL_EXPECT(empty.option_catalog.non_terminal_ip_scope[1].stable_id == "intermediate");
    PFL_EXPECT(empty.option_catalog.non_terminal_ip_scope[1].label == "Intermediate");
    PFL_EXPECT(empty.option_catalog.non_terminal_ip_scope[2].stable_id == "any");
    PFL_EXPECT(empty.option_catalog.non_terminal_ip_scope[2].label == "Any non-terminal IP");
    PFL_EXPECT(empty.configured_rule_count == 0U);
    PFL_EXPECT(empty.active_rule_count == 0U);
    PFL_EXPECT(empty.document->ports.include.empty());
    PFL_EXPECT(empty.document->ip_addresses.include.empty());
    PFL_EXPECT(empty.document->non_terminal_ip.include.empty());
    PFL_EXPECT(empty.document->non_terminal_ip.exclude.empty());
    PFL_EXPECT(empty.document->non_terminal_ip.applicability_known == true);
    PFL_EXPECT(empty.document->non_terminal_ip.applicable == true);
    PFL_EXPECT(empty.document->non_terminal_ip.status_text.empty());
    PFL_EXPECT(empty.document->traffic.packet_distribution.include.empty());
    PFL_EXPECT(empty.document->traffic.data_distribution.include.empty());
    PFL_EXPECT(empty.document->traffic.primary.size() == 3U);
    PFL_EXPECT(empty.document->traffic.directional_packets.size() == 2U);
    PFL_EXPECT(empty.document->traffic.directional_original_bytes.size() == 2U);
    PFL_EXPECT(empty.document->traffic.additional.size() == 7U);
    PFL_EXPECT(empty.document->service.include_text.empty());
    PFL_EXPECT(empty.document->service.exclude_text.empty());

    const auto make_port_row = [](
                                   std::string scope_id,
                                   const bool range_enabled,
                                   std::string primary_text,
                                   std::string secondary_text) {
        return FrontendAdvancedFlowFilterPortRowDto {
            .scope_id = std::move(scope_id),
            .range_enabled = range_enabled,
            .primary_text = std::move(primary_text),
            .secondary_text = std::move(secondary_text),
        };
    };

    const auto make_ip_row = [](
                                 std::string scope_id,
                                 const bool subnet_enabled,
                                 std::string address_text,
                                 std::string prefix_text) {
        return FrontendAdvancedFlowFilterIpAddressRowDto {
            .scope_id = std::move(scope_id),
            .subnet_enabled = subnet_enabled,
            .address_text = std::move(address_text),
            .prefix_text = std::move(prefix_text),
        };
    };

    const auto make_traffic_row = [](
                                      std::string metric_id,
                                      std::string unit_id,
                                      std::string min_text,
                                      std::string max_text) {
        return FrontendAdvancedFlowFilterTrafficRowDto {
            .metric_id = std::move(metric_id),
            .unit_id = std::move(unit_id),
            .min_text = std::move(min_text),
            .max_text = std::move(max_text),
        };
    };

    const auto make_time_row = [](
                                   std::string metric_id,
                                   std::string from_text,
                                   std::string to_text) {
        return FrontendAdvancedFlowFilterTimeRowDto {
            .metric_id = std::move(metric_id),
            .from_text = std::move(from_text),
            .to_text = std::move(to_text),
        };
    };

    const auto make_service_text_row = [](
                                           std::string operator_id,
                                           const bool case_sensitive,
                                           std::string text) {
        return FrontendAdvancedFlowFilterServiceTextRowDto {
            .operator_id = std::move(operator_id),
            .case_sensitive = case_sensitive,
            .text = std::move(text),
        };
    };

    const auto make_protocol_path_row = [](
                                            std::string selector_mode_id,
                                            std::string predicate_text) {
        return FrontendAdvancedFlowFilterProtocolPathRowDto {
            .selector_mode_id = std::move(selector_mode_id),
            .predicate_text = std::move(predicate_text),
        };
    };

    const auto make_contains_layer_row = [](
                                             std::string layer_stable_id,
                                             std::string identifier_mode_id,
                                             std::string exact_value_text) {
        return FrontendAdvancedFlowFilterContainsLayerRowDto {
            .layer_stable_id = std::move(layer_stable_id),
            .identifier_mode_id = std::move(identifier_mode_id),
            .exact_value_text = std::move(exact_value_text),
        };
    };

    const auto find_time_row = [](const auto& rows, const std::string_view metric_id) {
        return std::find_if(rows.begin(), rows.end(), [&](const auto& row) {
            return row.metric_id == metric_id;
        });
    };

    {
        FrontendSessionAdapter no_capture_adapter {};
        const auto parsed = no_capture_adapter.parse_advanced_flow_filter_structured_document(
            "format_version = 3\n"
            "section.time.enabled = false\n"
            "time.start.from = \"2026-08-27T14:32:17Z\"\n"
            "time.end.to = \"2026-08-27T14:35:00.123456Z\"\n"
            "time.overlap.from = \"2026-08-27T14:33:00.5Z\"\n"
            "time.duration.max = 2min\n"
        );
        PFL_EXPECT(parsed.status == FrontendAdvancedFlowFilterStructuredDocumentStatus::ok);
        PFL_REQUIRE(parsed.document.has_value());
        PFL_EXPECT(parsed.document->time.enabled == false);
        const auto start_row = find_time_row(parsed.document->time.ranges, "start");
        const auto end_row = find_time_row(parsed.document->time.ranges, "end");
        const auto overlap_row = find_time_row(parsed.document->time.ranges, "overlap");
        PFL_REQUIRE(start_row != parsed.document->time.ranges.end());
        PFL_REQUIRE(end_row != parsed.document->time.ranges.end());
        PFL_REQUIRE(overlap_row != parsed.document->time.ranges.end());
        PFL_EXPECT(start_row->from_text == "2026-08-27T14:32:17.000000Z");
        PFL_EXPECT(start_row->to_text.empty());
        PFL_EXPECT(end_row->from_text.empty());
        PFL_EXPECT(end_row->to_text == "2026-08-27T14:35:00.123456Z");
        PFL_EXPECT(overlap_row->from_text == "2026-08-27T14:33:00.500000Z");
        PFL_EXPECT(overlap_row->to_text.empty());
        PFL_EXPECT(parsed.document->time.duration.metric_id == "duration");
        PFL_EXPECT(parsed.document->time.duration.unit_id == "min");
        PFL_EXPECT(parsed.document->time.duration.max_text == "2");
        PFL_EXPECT(parsed.document->non_terminal_ip.applicability_known == false);
        PFL_EXPECT(parsed.document->non_terminal_ip.applicable == false);
        PFL_EXPECT(parsed.document->non_terminal_ip.status_text == "No current capture.");

        const auto round_trip = no_capture_adapter.apply_advanced_flow_filter_structured_document(
            parsed.document->canonical_text,
            *parsed.document
        );
        PFL_EXPECT(round_trip.status == FrontendAdvancedFlowFilterStructuredDocumentStatus::ok);
        PFL_REQUIRE(round_trip.document.has_value());
        PFL_EXPECT(round_trip.document->canonical_text == parsed.document->canonical_text);
        PFL_EXPECT(round_trip.configured_rule_count == 4U);
        PFL_EXPECT(round_trip.active_rule_count == 0U);
    }

    {
        const auto finite = adapter.parse_advanced_flow_filter_structured_document(
            "format_version = 3\n"
            "flow_protocol.include = udp\n"
            "directionality.exclude = bidirectional\n"
        );
        PFL_EXPECT(finite.status == FrontendAdvancedFlowFilterStructuredDocumentStatus::ok);
        PFL_REQUIRE(finite.document.has_value());
        PFL_EXPECT(finite.document->flow_protocol.enabled == true);
        PFL_EXPECT(finite.document->flow_protocol.include == std::vector<std::string>({"udp"}));
        PFL_EXPECT(finite.document->directionality.enabled == true);
        PFL_EXPECT(finite.document->directionality.exclude == std::vector<std::string>({"bidirectional"}));
        PFL_EXPECT(finite.configured_rule_count == 2U);
        PFL_EXPECT(finite.active_rule_count == 2U);
    }

    {
        const auto ports_snapshot = adapter.parse_advanced_flow_filter_structured_document(
            "format_version = 3\n"
            "port.either.include = 443\n"
            "port.a.exclude = 1000-2000\n"
        );
        PFL_EXPECT(ports_snapshot.status == FrontendAdvancedFlowFilterStructuredDocumentStatus::ok);
        PFL_REQUIRE(ports_snapshot.document.has_value());
        PFL_REQUIRE(ports_snapshot.document->ports.include.size() == 1U);
        PFL_REQUIRE(ports_snapshot.document->ports.exclude.size() == 1U);
        PFL_EXPECT(ports_snapshot.document->ports.include[0].scope_id == "either");
        PFL_EXPECT(ports_snapshot.document->ports.include[0].range_enabled == false);
        PFL_EXPECT(ports_snapshot.document->ports.include[0].primary_text == "443");
        PFL_EXPECT(ports_snapshot.document->ports.exclude[0].scope_id == "a");
        PFL_EXPECT(ports_snapshot.document->ports.exclude[0].range_enabled == true);
        PFL_EXPECT(ports_snapshot.document->ports.exclude[0].primary_text == "1000");
        PFL_EXPECT(ports_snapshot.document->ports.exclude[0].secondary_text == "2000");
    }

    {
        const auto ip_snapshot = adapter.parse_advanced_flow_filter_structured_document(
            "format_version = 3\n"
            "ip.either.include = 192.0.2.10\n"
            "ip.b.exclude = 2001:db8::/32\n"
        );
        PFL_EXPECT(ip_snapshot.status == FrontendAdvancedFlowFilterStructuredDocumentStatus::ok);
        PFL_REQUIRE(ip_snapshot.document.has_value());
        PFL_REQUIRE(ip_snapshot.document->ip_addresses.include.size() == 1U);
        PFL_REQUIRE(ip_snapshot.document->ip_addresses.exclude.size() == 1U);
        PFL_EXPECT(ip_snapshot.document->ip_addresses.include[0].scope_id == "either");
        PFL_EXPECT(ip_snapshot.document->ip_addresses.include[0].subnet_enabled == false);
        PFL_EXPECT(ip_snapshot.document->ip_addresses.include[0].address_text == "192.0.2.10");
        PFL_EXPECT(ip_snapshot.document->ip_addresses.exclude[0].scope_id == "b");
        PFL_EXPECT(ip_snapshot.document->ip_addresses.exclude[0].subnet_enabled == true);
        PFL_EXPECT(ip_snapshot.document->ip_addresses.exclude[0].address_text == "2001:0db8:0000:0000:0000:0000:0000:0000");
        PFL_EXPECT(ip_snapshot.document->ip_addresses.exclude[0].prefix_text == "32");
    }

    {
        const auto traffic_service_snapshot = adapter.parse_advanced_flow_filter_structured_document(
            "format_version = 3\n"
            "time.start.from = \"2026-08-27T14:32:17Z\"\n"
            "time.end.to = \"2026-08-27T14:35:00.123456Z\"\n"
            "time.overlap.from = \"2026-08-27T14:33:00.5Z\"\n"
            "traffic.packet_distribution.include = balanced\n"
            "traffic.data_distribution.exclude = mostly_a_to_b\n"
            "traffic.a_to_b.packet_count.min = 10\n"
            "traffic.b_to_a.packet_count.max = 1\n"
            "traffic.a_to_b.original_bytes.min = 2KiB\n"
            "traffic.b_to_a.original_bytes.max = 1MiB\n"
            "original_bytes.min = 4MiB\n"
            "captured_bytes.max = 512KiB\n"
            "time.duration.min = 2m\n"
            "max_original_packet_length.max = 2KiB\n"
            "tcp_syn_count.min = 3\n"
            "service.state.include = unknown\n"
            "service.contains.ci.include = \"youtube\"\n"
            "service.equals.cs.exclude = \"bulk-download.example.test\"\n"
        );
        PFL_EXPECT(traffic_service_snapshot.status == FrontendAdvancedFlowFilterStructuredDocumentStatus::ok);
        PFL_REQUIRE(traffic_service_snapshot.document.has_value());
        const auto start_row = find_time_row(traffic_service_snapshot.document->time.ranges, "start");
        const auto end_row = find_time_row(traffic_service_snapshot.document->time.ranges, "end");
        const auto overlap_row = find_time_row(traffic_service_snapshot.document->time.ranges, "overlap");
        const auto original_bytes_row = std::find_if(
            traffic_service_snapshot.document->traffic.primary.begin(),
            traffic_service_snapshot.document->traffic.primary.end(),
            [](const auto& row) { return row.metric_id == "original_bytes"; }
        );
        const auto a_to_b_packets_row = std::find_if(
            traffic_service_snapshot.document->traffic.directional_packets.begin(),
            traffic_service_snapshot.document->traffic.directional_packets.end(),
            [](const auto& row) { return row.metric_id == "a_to_b_packets"; }
        );
        const auto b_to_a_original_bytes_row = std::find_if(
            traffic_service_snapshot.document->traffic.directional_original_bytes.begin(),
            traffic_service_snapshot.document->traffic.directional_original_bytes.end(),
            [](const auto& row) { return row.metric_id == "b_to_a_original_bytes"; }
        );
        const auto max_original_packet_size_row = std::find_if(
            traffic_service_snapshot.document->traffic.additional.begin(),
            traffic_service_snapshot.document->traffic.additional.end(),
            [](const auto& row) { return row.metric_id == "max_original_packet_size"; }
        );
        PFL_REQUIRE(start_row != traffic_service_snapshot.document->time.ranges.end());
        PFL_REQUIRE(end_row != traffic_service_snapshot.document->time.ranges.end());
        PFL_REQUIRE(overlap_row != traffic_service_snapshot.document->time.ranges.end());
        PFL_REQUIRE(original_bytes_row != traffic_service_snapshot.document->traffic.primary.end());
        PFL_REQUIRE(a_to_b_packets_row != traffic_service_snapshot.document->traffic.directional_packets.end());
        PFL_REQUIRE(
            b_to_a_original_bytes_row !=
            traffic_service_snapshot.document->traffic.directional_original_bytes.end()
        );
        PFL_REQUIRE(max_original_packet_size_row != traffic_service_snapshot.document->traffic.additional.end());
        PFL_EXPECT(start_row->from_text == "2026-08-27T14:32:17.000000Z");
        PFL_EXPECT(end_row->to_text == "2026-08-27T14:35:00.123456Z");
        PFL_EXPECT(overlap_row->from_text == "2026-08-27T14:33:00.500000Z");
        PFL_EXPECT(traffic_service_snapshot.document->traffic.packet_distribution.include == std::vector<std::string>({"balanced"}));
        PFL_EXPECT(traffic_service_snapshot.document->traffic.data_distribution.exclude == std::vector<std::string>({"mostly_a_to_b"}));
        PFL_EXPECT(a_to_b_packets_row->min_text == "10");
        PFL_EXPECT(a_to_b_packets_row->unit_id == "count");
        PFL_EXPECT(original_bytes_row->unit_id == "MiB");
        PFL_EXPECT(original_bytes_row->min_text == "4");
        PFL_EXPECT(b_to_a_original_bytes_row->unit_id == "MiB");
        PFL_EXPECT(b_to_a_original_bytes_row->max_text == "1");
        PFL_EXPECT(traffic_service_snapshot.document->time.duration.unit_id == "min");
        PFL_EXPECT(traffic_service_snapshot.document->time.duration.min_text == "2");
        PFL_EXPECT(max_original_packet_size_row->unit_id == "KiB");
        PFL_EXPECT(max_original_packet_size_row->max_text == "2");
        PFL_EXPECT(traffic_service_snapshot.document->service.include_unrecognized == true);
        PFL_REQUIRE(traffic_service_snapshot.document->service.include_text.size() == 1U);
        PFL_REQUIRE(traffic_service_snapshot.document->service.exclude_text.size() == 1U);
        PFL_EXPECT(traffic_service_snapshot.document->service.include_text[0].operator_id == "contains");
        PFL_EXPECT(traffic_service_snapshot.document->service.include_text[0].case_sensitive == false);
        PFL_EXPECT(traffic_service_snapshot.document->service.include_text[0].text == "youtube");
        PFL_EXPECT(traffic_service_snapshot.document->service.exclude_text[0].operator_id == "equals");
        PFL_EXPECT(traffic_service_snapshot.document->service.exclude_text[0].case_sensitive == true);
    }

    {
        const auto protocol_path_snapshot = adapter.parse_advanced_flow_filter_structured_document(
            "format_version = 3\n"
            "protocol_path.prefix.include = EthernetII > IPv4 > UDP > Geneve(vni=100)\n"
            "protocol_path.exact.exclude = EthernetII > IPv4 > TCP\n"
            "protocol_path.contains.include = GTP-U(teid=0x12345678)\n"
            "protocol_path.contains.exclude = VLAN(vid=100)\n"
        );
        PFL_EXPECT(protocol_path_snapshot.status == FrontendAdvancedFlowFilterStructuredDocumentStatus::ok);
        PFL_REQUIRE(protocol_path_snapshot.document.has_value());
        PFL_REQUIRE(protocol_path_snapshot.document->protocol_path.include.size() == 1U);
        PFL_REQUIRE(protocol_path_snapshot.document->protocol_path.exclude.size() == 1U);
        PFL_REQUIRE(protocol_path_snapshot.document->contains_layer.include.size() == 1U);
        PFL_REQUIRE(protocol_path_snapshot.document->contains_layer.exclude.size() == 1U);
        PFL_EXPECT(protocol_path_snapshot.document->protocol_path.include[0].selector_mode_id == "identity");
        PFL_EXPECT(protocol_path_snapshot.document->protocol_path.include[0].predicate_text ==
            "EthernetII > IPv4 > UDP > Geneve(vni=100)");
        PFL_EXPECT(protocol_path_snapshot.document->protocol_path.exclude[0].selector_mode_id == "terminal");
        PFL_EXPECT(protocol_path_snapshot.document->protocol_path.exclude[0].predicate_text ==
            "EthernetII > IPv4 > TCP");
        PFL_EXPECT(protocol_path_snapshot.document->contains_layer.include[0].layer_stable_id == "gtpu");
        PFL_EXPECT(protocol_path_snapshot.document->contains_layer.include[0].identifier_mode_id == "exact");
        PFL_EXPECT(protocol_path_snapshot.document->contains_layer.include[0].exact_value_text == "0x12345678");
        PFL_EXPECT(protocol_path_snapshot.document->contains_layer.exclude[0].layer_stable_id == "vlan");
        PFL_EXPECT(protocol_path_snapshot.document->contains_layer.exclude[0].identifier_mode_id == "exact");
        PFL_EXPECT(protocol_path_snapshot.document->contains_layer.exclude[0].exact_value_text == "100");
    }

    {
        const auto absent_snapshot = adapter.parse_advanced_flow_filter_structured_document(
            "format_version = 3\n"
            "protocol_path.prefix.include = EthernetII > VLAN(vid=999) > IPv4\n"
            "protocol_path.contains.include = Geneve(vni=999)\n"
        );
        PFL_EXPECT(absent_snapshot.status == FrontendAdvancedFlowFilterStructuredDocumentStatus::ok);
        PFL_REQUIRE(absent_snapshot.document.has_value());
        PFL_REQUIRE(absent_snapshot.document->protocol_path.include.size() == 1U);
        PFL_REQUIRE(absent_snapshot.document->contains_layer.include.size() == 1U);
        PFL_EXPECT(absent_snapshot.document->protocol_path.include[0].status_text == "Not present in current capture");
        PFL_EXPECT(absent_snapshot.document->contains_layer.include[0].status_text == "Not present in current capture");
        PFL_EXPECT(absent_snapshot.configured_rule_count == 2U);
        PFL_EXPECT(absent_snapshot.active_rule_count == 2U);
    }

    {
        FrontendSessionAdapter tunnel_adapter {};
        PFL_REQUIRE(tunnel_adapter.open_capture(
            fixture_path("parsing/vxlan/10_vxlan_same_inner_tuple_different_vni.pcap")
        ).opened);

        const auto tunnel_empty = tunnel_adapter.parse_advanced_flow_filter_structured_document("format_version = 3\n");
        PFL_EXPECT(tunnel_empty.status == FrontendAdvancedFlowFilterStructuredDocumentStatus::ok);
        PFL_REQUIRE(tunnel_empty.document.has_value());

        const auto contains_snapshot = tunnel_adapter.parse_advanced_flow_filter_structured_document(
            "format_version = 3\n"
            "protocol_path.contains.include = VXLAN(vni=100)\n"
            "protocol_path.contains.include = VXLAN(vni=200)\n"
            "protocol_path.contains.include = VXLAN(vni=300)\n"
        );
        PFL_EXPECT(contains_snapshot.status == FrontendAdvancedFlowFilterStructuredDocumentStatus::ok);
        PFL_REQUIRE(contains_snapshot.document.has_value());
        PFL_REQUIRE(contains_snapshot.document->contains_layer.include.size() == 3U);
        PFL_EXPECT(contains_snapshot.document->contains_layer.include[0].applicability_known == true);
        PFL_EXPECT(contains_snapshot.document->contains_layer.include[0].applicable == true);
        PFL_EXPECT(contains_snapshot.document->contains_layer.include[0].status_text.empty());
        PFL_EXPECT(contains_snapshot.document->contains_layer.include[1].applicability_known == true);
        PFL_EXPECT(contains_snapshot.document->contains_layer.include[1].applicable == true);
        PFL_EXPECT(contains_snapshot.document->contains_layer.include[1].status_text.empty());
        PFL_EXPECT(contains_snapshot.document->contains_layer.include[2].applicability_known == true);
        PFL_EXPECT(contains_snapshot.document->contains_layer.include[2].applicable == false);
        PFL_EXPECT(contains_snapshot.document->contains_layer.include[2].status_text == "Not present in current capture");

        const auto tunnel_baseline = tunnel_adapter.query_flows(session_detail::FlowQuery {});
        const auto identity_stats = tunnel_adapter.get_protocol_path_statistics(ProtocolPathStatisticsMode::identity_tree);
        const auto selected_prefix_row = std::find_if(
            identity_stats.begin(),
            identity_stats.end(),
            [](const auto& row) {
                return row.advanced_filter_predicate_text ==
                    "EthernetII > IPv4 > UDP > VXLAN(vni=100)";
            }
        );
        PFL_REQUIRE(selected_prefix_row != identity_stats.end());

        auto draft = *tunnel_empty.document;
        draft.protocol_path.enabled = true;
        draft.protocol_path.include = {
            make_protocol_path_row("identity", selected_prefix_row->advanced_filter_predicate_text),
        };
        const auto applied = tunnel_adapter.apply_advanced_flow_filter_structured_document(
            tunnel_empty.document->canonical_text,
            draft
        );
        PFL_EXPECT(applied.status == FrontendAdvancedFlowFilterStructuredDocumentStatus::ok);
        PFL_REQUIRE(applied.document.has_value());
        PFL_REQUIRE(applied.document->protocol_path.include.size() == 1U);
        PFL_EXPECT(applied.document->protocol_path.include[0].predicate_text ==
            selected_prefix_row->advanced_filter_predicate_text);
        PFL_EXPECT(applied.document->protocol_path.include[0].full_text == selected_prefix_row->path_text);
        PFL_EXPECT(applied.document->protocol_path.include[0].status_text.empty());

        const auto applied_query = tunnel_adapter.query_advanced_flows_text(
            applied.document->canonical_text,
            std::nullopt,
            std::nullopt,
            std::nullopt
        );
        PFL_EXPECT(applied_query.status == FrontendAdvancedFlowQueryStatus::ok);
        PFL_EXPECT(applied_query.result_count_before_limit > 0U);
        PFL_EXPECT(applied_query.result_count_before_limit < tunnel_baseline.result_count_before_limit);
    }

    const auto expect_update_matches_direct = [&](const auto& updated) {
        PFL_EXPECT(updated.status == FrontendAdvancedFlowFilterStructuredDocumentStatus::ok);
        PFL_REQUIRE(updated.document.has_value());
        const auto reparsed = require_parse_success(updated.document->canonical_text);
        const auto effective = session_detail::make_effective_advanced_flow_filter_spec(reparsed.document);
        const auto direct = adapter.query_advanced_flows(effective, std::nullopt, std::nullopt, std::nullopt);
        const auto from_text =
            adapter.query_advanced_flows_text(updated.document->canonical_text, std::nullopt, std::nullopt, std::nullopt);
        PFL_EXPECT(direct.status == FrontendAdvancedFlowQueryStatus::ok);
        PFL_EXPECT(from_text.status == FrontendAdvancedFlowQueryStatus::ok);
        PFL_EXPECT(updated.configured_rule_count == from_text.configured_rule_count);
        PFL_EXPECT(updated.active_rule_count == from_text.active_rule_count);
        PFL_EXPECT(from_text.result_count_before_limit == direct.result_count_before_limit);
        expect_indices_equal(from_text.ordered_flow_indices, direct.ordered_flow_indices);
        return reparsed.document;
    };

    const auto expect_apply_matches_direct =
        [&](const std::string_view base_text, const FrontendAdvancedFlowFilterStructuredDocumentDto& draft) {
            const auto updated = adapter.apply_advanced_flow_filter_structured_document(base_text, draft);
            return std::pair {updated, expect_update_matches_direct(updated)};
        };

    {
        PFL_EXPECT(empty.document->non_terminal_ip.enabled);
        const std::string text =
            "format_version = 3\n"
            "non_terminal_ip.outer.include = 192.0.2.60\n"
            "non_terminal_ip.any.include = 10.60.0.0/24\n"
            "non_terminal_ip.intermediate.exclude = 2001:db8:60::/64\n";
        const auto parsed = adapter.parse_advanced_flow_filter_structured_document(text);
        PFL_EXPECT(parsed.status == FrontendAdvancedFlowFilterStructuredDocumentStatus::ok);
        PFL_REQUIRE(parsed.document.has_value());
        const auto& section = parsed.document->non_terminal_ip;
        PFL_REQUIRE(section.include.size() == 2U);
        PFL_REQUIRE(section.exclude.size() == 1U);
        PFL_EXPECT(section.include[0].scope_id == "outer");
        PFL_EXPECT(!section.include[0].subnet_enabled);
        PFL_EXPECT(section.include[0].address_text == "192.0.2.60");
        PFL_EXPECT(section.include[1].scope_id == "any");
        PFL_EXPECT(section.include[1].subnet_enabled);
        PFL_EXPECT(section.include[1].address_text == "10.60.0.0");
        PFL_EXPECT(section.include[1].prefix_text == "24");
        PFL_EXPECT(section.exclude[0].scope_id == "intermediate");
        PFL_EXPECT(section.exclude[0].subnet_enabled);
        PFL_EXPECT(section.exclude[0].address_text == "2001:0db8:0060:0000:0000:0000:0000:0000");
        PFL_EXPECT(section.exclude[0].prefix_text == "64");
        const auto roundtrip = expect_apply_matches_direct(parsed.document->canonical_text, *parsed.document);
        PFL_REQUIRE(roundtrip.first.document.has_value());
        PFL_EXPECT(roundtrip.first.document->canonical_text == parsed.document->canonical_text);

        auto draft = *empty.document;
        draft.non_terminal_ip.include = section.include;
        draft.non_terminal_ip.exclude = section.exclude;
        const auto added = expect_apply_matches_direct(empty.document->canonical_text, draft);
        PFL_REQUIRE(added.first.document.has_value());
        PFL_EXPECT(added.first.document->canonical_text == parsed.document->canonical_text);
        draft = *added.first.document;
        draft.non_terminal_ip.include[0] = make_ip_row("intermediate", false, "192.0.2.61", "");
        draft.non_terminal_ip.exclude[0] = make_ip_row("outer", true, "2001:db8:61::", "64");
        const auto changed = expect_apply_matches_direct(added.first.document->canonical_text, draft);
        PFL_REQUIRE(changed.first.document.has_value());
        PFL_EXPECT(changed.second.configured_spec.non_terminal_ip.ipv4_include[0].value == ipv4(192, 0, 2, 61));
        PFL_EXPECT(changed.second.configured_spec.non_terminal_ip.ipv4_include[0].scope ==
            AdvancedFlowFilterNonTerminalIpScope::intermediate);
        PFL_EXPECT(changed.second.configured_spec.non_terminal_ip.ipv6_exclude[0].scope ==
            AdvancedFlowFilterNonTerminalIpScope::outer);

        const auto saved_text = changed.first.document->canonical_text;
        const auto expect_invalid_row = [&](const FrontendAdvancedFlowFilterIpAddressRowDto& row,
                                            const std::string_view field_id) {
            auto invalid_draft = *changed.first.document;
            invalid_draft.non_terminal_ip.include.push_back(row);
            const auto invalid = adapter.apply_advanced_flow_filter_structured_document(saved_text, invalid_draft);
            PFL_EXPECT(invalid.status == FrontendAdvancedFlowFilterStructuredDocumentStatus::invalid_document_update);
            PFL_REQUIRE(invalid.update_issue.has_value());
            PFL_EXPECT(invalid.update_issue->section_id == "non_terminal_ip");
            PFL_EXPECT(invalid.update_issue->group == "include");
            PFL_EXPECT(invalid.update_issue->row_index == std::optional<std::size_t> {2U});
            PFL_EXPECT(invalid.update_issue->field_id == field_id);
            if (row.address_text.find_first_of("#\r\n") != std::string::npos ||
                row.prefix_text.find_first_of("#\r\n") != std::string::npos) {
                PFL_EXPECT(invalid.update_issue->message.find("comment or line-break") != std::string::npos);
            }
            PFL_REQUIRE(invalid.document.has_value());
            PFL_EXPECT(invalid.document->canonical_text == saved_text);
            PFL_EXPECT(invalid.document->non_terminal_ip.include.size() == 2U);
            PFL_EXPECT(invalid.document->non_terminal_ip.exclude.size() == 1U);
            PFL_EXPECT(invalid.document->flow_protocol.include.empty());
            PFL_EXPECT(changed.first.document->canonical_text == saved_text);
            const auto preserved = adapter.parse_advanced_flow_filter_structured_document(saved_text);
            PFL_REQUIRE(preserved.document.has_value());
            PFL_EXPECT(preserved.document->canonical_text == saved_text);
            PFL_EXPECT(preserved.document->non_terminal_ip.include.size() == 2U);
            PFL_EXPECT(preserved.document->non_terminal_ip.exclude.size() == 1U);
        };
        expect_invalid_row(make_ip_row("source", false, "192.0.2.60", ""), "scope_id");
        expect_invalid_row(make_ip_row("outer", false, "300.1.2.3", ""), "address_text");
        expect_invalid_row(make_ip_row("any", true, "2001:db8::", "129"), "prefix_text");
        expect_invalid_row(make_ip_row("outer", true, "192.0.2.0", ""), "prefix_text");
        expect_invalid_row(make_ip_row("outer", true, "192.0.2.60 #note", "24"), "address_text");
        expect_invalid_row(make_ip_row("outer", false, "192.0.2.60 #note", ""), "address_text");
        expect_invalid_row(make_ip_row("intermediate", true, "192.0.2.60",
            "24\nflow_protocol.include = udp"), "prefix_text");
        expect_invalid_row(make_ip_row("any", true, "192.0.2.60\r\nflow_protocol.include = udp",
            "24"), "address_text");

        draft = *changed.first.document;
        draft.non_terminal_ip.enabled = false;
        draft.non_terminal_ip.include.clear();
        draft.non_terminal_ip.exclude.clear();
        const auto disabled = expect_apply_matches_direct(saved_text, draft);
        PFL_REQUIRE(disabled.first.document.has_value());
        PFL_EXPECT(!disabled.first.document->non_terminal_ip.enabled);
        PFL_EXPECT(disabled.first.document->non_terminal_ip.include.size() == 2U);
        PFL_EXPECT(disabled.first.document->non_terminal_ip.exclude.size() == 1U);
        PFL_EXPECT(disabled.first.configured_rule_count == 3U);
        PFL_EXPECT(disabled.first.active_rule_count == 0U);
        PFL_EXPECT(disabled.first.document->canonical_text.find("section.non_terminal_ip.enabled = false") !=
            std::string::npos);
        const auto disabled_roundtrip = expect_apply_matches_direct(
            disabled.first.document->canonical_text, *disabled.first.document
        );
        PFL_REQUIRE(disabled_roundtrip.first.document.has_value());
        PFL_EXPECT(disabled_roundtrip.first.document->canonical_text == disabled.first.document->canonical_text);
        draft = *changed.first.document;
        draft.non_terminal_ip.include.clear();
        draft.non_terminal_ip.exclude.clear();
        const auto removed = expect_apply_matches_direct(saved_text, draft);
        PFL_REQUIRE(removed.first.document.has_value());
        PFL_EXPECT(removed.first.document->non_terminal_ip.include.empty());
        PFL_EXPECT(removed.first.document->non_terminal_ip.exclude.empty());
        PFL_EXPECT(removed.first.document->canonical_text == empty.document->canonical_text);
    }

    {
        FrontendSessionAdapter ignored_adapter {};
        auto settings = ignored_adapter.get_settings();
        settings.ignore_non_terminal_ip_endpoints_when_grouping_flows = true;
        (void)ignored_adapter.update_settings(settings);
        PFL_REQUIRE(ignored_adapter.open_capture(
            fixture_path("parsing/ip_encapsulation/12_nested_ipv4_in_ipv4_in_ipv4_udp.pcap")
        ).opened);
        const std::string text =
            "format_version = 3\n"
            "non_terminal_ip.outer.include = 192.0.2.60\n";
        const auto parsed = ignored_adapter.parse_advanced_flow_filter_structured_document(text);
        PFL_EXPECT(parsed.status == FrontendAdvancedFlowFilterStructuredDocumentStatus::ok);
        PFL_REQUIRE(parsed.document.has_value());
        PFL_EXPECT(parsed.document->non_terminal_ip.applicability_known);
        PFL_EXPECT(!parsed.document->non_terminal_ip.applicable);
        PFL_EXPECT(parsed.document->non_terminal_ip.status_text ==
            "Non-terminal IP metadata was not retained because it was ignored when this capture was imported.");
        auto draft = *parsed.document;
        draft.non_terminal_ip.include[0].address_text = "192.0.2.61";
        const auto applied = ignored_adapter.apply_advanced_flow_filter_structured_document(text, draft);
        PFL_EXPECT(applied.status == FrontendAdvancedFlowFilterStructuredDocumentStatus::ok);
        PFL_REQUIRE(applied.document.has_value());
        PFL_EXPECT(applied.document->non_terminal_ip.include[0].address_text == "192.0.2.61");
        PFL_EXPECT(!applied.document->non_terminal_ip.applicable);
        const auto query = ignored_adapter.query_advanced_flows_text(
            applied.document->canonical_text, std::nullopt, std::nullopt, std::nullopt
        );
        PFL_EXPECT(query.status == FrontendAdvancedFlowQueryStatus::non_terminal_ip_metadata_unavailable);
        draft = *applied.document;
        draft.non_terminal_ip.enabled = false;
        const auto disabled = ignored_adapter.apply_advanced_flow_filter_structured_document(
            applied.document->canonical_text, draft
        );
        PFL_EXPECT(disabled.status == FrontendAdvancedFlowFilterStructuredDocumentStatus::ok);
        PFL_REQUIRE(disabled.document.has_value());
        PFL_EXPECT(disabled.document->non_terminal_ip.include.size() == 1U);
        const auto disabled_query = ignored_adapter.query_advanced_flows_text(
            disabled.document->canonical_text, std::nullopt, std::nullopt, std::nullopt
        );
        PFL_EXPECT(disabled_query.status == FrontendAdvancedFlowQueryStatus::ok);
    }

    {
        const auto no_op = adapter.update_advanced_flow_filter_structured_section(
            empty.document->canonical_text,
            "address_family",
            empty.document->address_family.enabled,
            empty.document->address_family.include,
            empty.document->address_family.exclude
        );
        PFL_EXPECT(no_op.status == FrontendAdvancedFlowFilterStructuredDocumentStatus::ok);
        PFL_REQUIRE(no_op.document.has_value());
        PFL_EXPECT(no_op.document->canonical_text == empty.document->canonical_text);
    }

    {
        const auto updated = adapter.update_advanced_flow_filter_structured_section(
            empty.document->canonical_text,
            "address_family",
            true,
            {"ipv4"},
            {"ipv6"}
        );
        const auto reparsed = expect_update_matches_direct(updated);
        PFL_EXPECT((reparsed.configured_spec.address_family.include == std::vector<FlowAddressFamily> {
            FlowAddressFamily::ipv4
        }));
        PFL_EXPECT((reparsed.configured_spec.address_family.exclude == std::vector<FlowAddressFamily> {
            FlowAddressFamily::ipv6
        }));
    }

    {
        const auto updated = adapter.update_advanced_flow_filter_structured_section(
            empty.document->canonical_text,
            "flow_protocol",
            true,
            {"udp"},
            {"tcp"}
        );
        const auto reparsed = expect_update_matches_direct(updated);
        PFL_EXPECT((reparsed.configured_spec.flow_protocol.include == std::vector<ProtocolId> {
            ProtocolId::udp
        }));
        PFL_EXPECT((reparsed.configured_spec.flow_protocol.exclude == std::vector<ProtocolId> {
            ProtocolId::tcp
        }));
    }

    {
        const auto updated = adapter.update_advanced_flow_filter_structured_section(
            empty.document->canonical_text,
            "detected_protocol",
            true,
            {"mqtt", "amqp", "ntp"},
            {}
        );
        const auto reparsed = expect_update_matches_direct(updated);
        PFL_EXPECT((reparsed.configured_spec.detected_protocol.include == std::vector<FlowProtocolHint> {
            FlowProtocolHint::mqtt,
            FlowProtocolHint::amqp,
            FlowProtocolHint::ntp,
        }));
        PFL_REQUIRE(updated.document.has_value());
        PFL_EXPECT(updated.document->canonical_text.find("detected_protocol.include = mqtt\n") != std::string::npos);
        PFL_EXPECT(updated.document->canonical_text.find("detected_protocol.include = amqp\n") != std::string::npos);
        PFL_EXPECT(updated.document->canonical_text.find("detected_protocol.include = ntp\n") != std::string::npos);
    }

    {
        const auto updated = adapter.update_advanced_flow_filter_structured_section(
            empty.document->canonical_text,
            "tls_version",
            true,
            {"unknown"},
            {}
        );
        const auto reparsed = expect_update_matches_direct(updated);
        PFL_EXPECT((reparsed.configured_spec.tls_version.include == std::vector<TlsVersionHint> {
            TlsVersionHint::unknown
        }));
    }

    {
        const auto updated = adapter.update_advanced_flow_filter_structured_section(
            empty.document->canonical_text,
            "quic_version",
            true,
            {"unknown"},
            {}
        );
        const auto reparsed = expect_update_matches_direct(updated);
        PFL_EXPECT((reparsed.configured_spec.quic_version.include == std::vector<QuicVersionHint> {
            QuicVersionHint::unknown
        }));
    }

    {
        const auto updated = adapter.update_advanced_flow_filter_structured_section(
            empty.document->canonical_text,
            "directionality",
            true,
            {"unidirectional"},
            {"bidirectional"}
        );
        const auto reparsed = expect_update_matches_direct(updated);
        PFL_EXPECT((reparsed.configured_spec.directionality.include == std::vector<AdvancedFlowFilterDirectionality> {
            AdvancedFlowFilterDirectionality::unidirectional
        }));
        PFL_EXPECT((reparsed.configured_spec.directionality.exclude == std::vector<AdvancedFlowFilterDirectionality> {
            AdvancedFlowFilterDirectionality::bidirectional
        }));
    }

    {
        auto draft = *empty.document;
        draft.ports.enabled = true;
        draft.ports.include = {
            make_port_row("either", false, "443", ""),
            make_port_row("a", true, "53000", "53010"),
        };
        draft.ports.exclude = {
            make_port_row("b", true, "1", "1023"),
        };
        const auto applied = expect_apply_matches_direct(empty.document->canonical_text, draft);
        const auto& reparsed = applied.second;
        PFL_REQUIRE(reparsed.configured_spec.ports.include.size() == 2U);
        PFL_REQUIRE(reparsed.configured_spec.ports.exclude.size() == 1U);
        PFL_EXPECT(reparsed.configured_spec.ports.include[0].range.first == 443U);
        PFL_EXPECT(reparsed.configured_spec.ports.include[0].range.last == 443U);
        PFL_EXPECT(reparsed.configured_spec.ports.include[1].scope == AdvancedFlowFilterPortScope::endpoint_a);
        PFL_EXPECT(reparsed.configured_spec.ports.include[1].range.first == 53000U);
        PFL_EXPECT(reparsed.configured_spec.ports.include[1].range.last == 53010U);
        PFL_EXPECT(reparsed.configured_spec.ports.exclude[0].scope == AdvancedFlowFilterPortScope::endpoint_b);
        PFL_EXPECT(reparsed.configured_spec.ports.exclude[0].range.first == 1U);
        PFL_EXPECT(reparsed.configured_spec.ports.exclude[0].range.last == 1023U);
    }

    {
        auto draft = *empty.document;
        draft.ip_addresses.enabled = true;
        draft.ip_addresses.include = {
            make_ip_row("either", false, "192.0.2.10", ""),
            make_ip_row("b", true, "2001:db8::", "32"),
        };
        draft.ip_addresses.exclude = {
            make_ip_row("a", true, "10.0.0.0", "8"),
        };
        const auto applied = expect_apply_matches_direct(empty.document->canonical_text, draft);
        const auto& reparsed = applied.second;
        PFL_REQUIRE(reparsed.configured_spec.addresses.ipv4_include.size() == 1U);
        PFL_REQUIRE(reparsed.configured_spec.addresses.ipv6_include.size() == 1U);
        PFL_REQUIRE(reparsed.configured_spec.addresses.ipv4_exclude.size() == 1U);
        PFL_EXPECT(reparsed.configured_spec.addresses.ipv4_include[0].value == ipv4(192, 0, 2, 10));
        PFL_EXPECT(reparsed.configured_spec.addresses.ipv6_include[0].scope == AdvancedFlowFilterEndpointScope::endpoint_b);
        PFL_EXPECT(reparsed.configured_spec.addresses.ipv6_include[0].prefix_length == 32U);
        PFL_EXPECT(reparsed.configured_spec.addresses.ipv4_exclude[0].scope == AdvancedFlowFilterEndpointScope::endpoint_a);
        PFL_EXPECT(reparsed.configured_spec.addresses.ipv4_exclude[0].prefix_length == 8U);
    }

    {
        auto draft = *empty.document;
        draft.traffic.enabled = true;
        draft.traffic.packet_distribution.include = {"balanced"};
        draft.traffic.data_distribution.exclude = {"mostly_a_to_b"};
        draft.traffic.primary = {
            make_traffic_row("packets", "count", "9007199254740993", ""),
            make_traffic_row("original_bytes", "MiB", "4", "8"),
            make_traffic_row("captured_bytes", "KiB", "", "512"),
        };
        draft.traffic.directional_packets = {
            make_traffic_row("a_to_b_packets", "count", "10", "20"),
            make_traffic_row("b_to_a_packets", "count", "", "1"),
        };
        draft.traffic.directional_original_bytes = {
            make_traffic_row("a_to_b_original_bytes", "KiB", "2", ""),
            make_traffic_row("b_to_a_original_bytes", "MiB", "", "1"),
        };
        draft.time.enabled = true;
        draft.time.duration = make_traffic_row("duration", "min", "2", "");
        draft.traffic.additional = {
            make_traffic_row("max_original_packet_size", "KiB", "", "2"),
            make_traffic_row("max_captured_packet_size", "B", "1500", ""),
            make_traffic_row("fragmented_packet_count", "count", "", ""),
            make_traffic_row("truncated_packet_count", "count", "", ""),
            make_traffic_row("tcp_syn_count", "count", "3", ""),
            make_traffic_row("tcp_fin_count", "count", "", "7"),
            make_traffic_row("tcp_rst_count", "count", "", ""),
        };
        const auto applied = expect_apply_matches_direct(empty.document->canonical_text, draft);
        const auto& reparsed = applied.second;
        PFL_EXPECT((reparsed.configured_spec.aggregate.packet_distribution.include == std::vector<DirectionDistribution> {
            DirectionDistribution::balanced
        }));
        PFL_EXPECT((reparsed.configured_spec.aggregate.data_distribution.exclude == std::vector<DirectionDistribution> {
            DirectionDistribution::mostly_a_to_b
        }));
        PFL_REQUIRE(reparsed.configured_spec.aggregate.packet_count.has_value());
        PFL_REQUIRE(reparsed.configured_spec.aggregate.a_to_b_packet_count.has_value());
        PFL_REQUIRE(reparsed.configured_spec.aggregate.b_to_a_packet_count.has_value());
        PFL_REQUIRE(reparsed.configured_spec.aggregate.a_to_b_original_bytes.has_value());
        PFL_REQUIRE(reparsed.configured_spec.aggregate.b_to_a_original_bytes.has_value());
        PFL_EXPECT(reparsed.configured_spec.aggregate.packet_count->min == std::optional<std::uint64_t> {9007199254740993ULL});
        PFL_EXPECT(reparsed.configured_spec.aggregate.original_bytes->min == std::optional<std::uint64_t> {4ULL * 1024ULL * 1024ULL});
        PFL_EXPECT(reparsed.configured_spec.aggregate.original_bytes->max == std::optional<std::uint64_t> {8ULL * 1024ULL * 1024ULL});
        PFL_EXPECT(reparsed.configured_spec.aggregate.captured_bytes->max == std::optional<std::uint64_t> {512ULL * 1024ULL});
        PFL_EXPECT(reparsed.configured_spec.aggregate.a_to_b_packet_count->min == std::optional<std::uint64_t> {10ULL});
        PFL_EXPECT(reparsed.configured_spec.aggregate.a_to_b_packet_count->max == std::optional<std::uint64_t> {20ULL});
        PFL_EXPECT(reparsed.configured_spec.aggregate.b_to_a_packet_count->max == std::optional<std::uint64_t> {1ULL});
        PFL_EXPECT(reparsed.configured_spec.aggregate.a_to_b_original_bytes->min == std::optional<std::uint64_t> {2048ULL});
        PFL_EXPECT(reparsed.configured_spec.aggregate.b_to_a_original_bytes->max == std::optional<std::uint64_t> {1048576ULL});
        PFL_EXPECT(reparsed.configured_spec.time.duration_us->min == std::optional<std::uint64_t> {120000000ULL});
        PFL_EXPECT(reparsed.configured_spec.aggregate.max_original_packet_length->max == std::optional<std::uint32_t> {2048U});
        PFL_EXPECT(reparsed.configured_spec.aggregate.max_captured_packet_length->min == std::optional<std::uint32_t> {1500U});
        PFL_EXPECT(reparsed.configured_spec.aggregate.tcp_syn_count->min == std::optional<std::uint64_t> {3ULL});
        PFL_EXPECT(reparsed.configured_spec.aggregate.tcp_fin_count->max == std::optional<std::uint64_t> {7ULL});
        PFL_EXPECT(applied.first.document->canonical_text.find("packet_count.min = 9007199254740993") != std::string::npos);
        PFL_EXPECT(applied.first.document->canonical_text.find("traffic.packet_distribution.include = balanced") != std::string::npos);
        PFL_EXPECT(applied.first.document->canonical_text.find("traffic.b_to_a.original_bytes.max = 1MiB") != std::string::npos);
    }

    {
        auto draft = *empty.document;
        draft.service.enabled = true;
        draft.service.include_recognized = true;
        draft.service.include_unrecognized = true;
        draft.service.include_text = {
            make_service_text_row("contains", false, "youtube"),
        };
        draft.service.exclude_recognized = false;
        draft.service.exclude_unrecognized = true;
        draft.service.exclude_text = {
            make_service_text_row("starts_with", true, "bulk"),
        };
        const auto applied = expect_apply_matches_direct(empty.document->canonical_text, draft);
        const auto& reparsed = applied.second;
        PFL_REQUIRE(reparsed.configured_spec.service.include.size() == 3U);
        PFL_REQUIRE(reparsed.configured_spec.service.exclude.size() == 2U);
        PFL_EXPECT(reparsed.configured_spec.service.include[0].kind == AdvancedFlowFilterServicePredicateKind::known);
        PFL_EXPECT(reparsed.configured_spec.service.include[1].kind == AdvancedFlowFilterServicePredicateKind::unknown);
        PFL_EXPECT(reparsed.configured_spec.service.include[2].kind == AdvancedFlowFilterServicePredicateKind::contains);
        PFL_EXPECT(reparsed.configured_spec.service.include[2].value == "youtube");
        PFL_EXPECT(reparsed.configured_spec.service.exclude[0].kind == AdvancedFlowFilterServicePredicateKind::unknown);
        PFL_EXPECT(reparsed.configured_spec.service.exclude[1].kind == AdvancedFlowFilterServicePredicateKind::starts_with);
        PFL_EXPECT(reparsed.configured_spec.service.exclude[1].case_sensitivity ==
            AdvancedFlowFilterStringCaseSensitivity::case_sensitive);
    }

    {
        FrontendSessionAdapter tunnel_adapter {};
        PFL_REQUIRE(tunnel_adapter.open_capture(
            fixture_path("parsing/vxlan/10_vxlan_same_inner_tuple_different_vni.pcap")
        ).opened);

        const auto tunnel_empty = tunnel_adapter.parse_advanced_flow_filter_structured_document("format_version = 3\n");
        PFL_EXPECT(tunnel_empty.status == FrontendAdvancedFlowFilterStructuredDocumentStatus::ok);
        PFL_REQUIRE(tunnel_empty.document.has_value());

        const auto tunnel_baseline =
            tunnel_adapter.query_advanced_flows_text("format_version = 3\n", std::nullopt, std::nullopt, std::nullopt);
        PFL_EXPECT(tunnel_baseline.status == FrontendAdvancedFlowQueryStatus::ok);

        const auto kind_stats = tunnel_adapter.get_protocol_path_statistics(ProtocolPathStatisticsMode::kind_overview);
        const auto kind_stats_row = std::find_if(
            kind_stats.begin(),
            kind_stats.end(),
            [](const auto& row) {
                return row.path_text.find("VXLAN") != std::string::npos;
            }
        );
        const auto identity_stats = tunnel_adapter.get_protocol_path_statistics(ProtocolPathStatisticsMode::identity_tree);
        const auto identity_stats_row = std::find_if(
            identity_stats.begin(),
            identity_stats.end(),
            [](const auto& row) {
                return row.advanced_filter_predicate_text == "EthernetII > IPv4 > UDP > VXLAN(vni=100)";
            }
        );
        const auto terminal_stats = tunnel_adapter.get_protocol_path_statistics(ProtocolPathStatisticsMode::terminal_paths);
        const auto terminal_stats_row = std::find_if(
            terminal_stats.begin(),
            terminal_stats.end(),
            [](const auto& row) {
                return row.advanced_filter_predicate_text ==
                    "EthernetII > IPv4 > UDP > VXLAN(vni=100) > EthernetII > IPv4 > TCP";
            }
        );
        PFL_REQUIRE(kind_stats_row != kind_stats.end());
        PFL_REQUIRE(identity_stats_row != identity_stats.end());
        PFL_REQUIRE(terminal_stats_row != terminal_stats.end());

        const auto kind_row = tunnel_adapter.get_advanced_flow_filter_protocol_path_row(
            ProtocolPathStatisticsMode::kind_overview,
            kind_stats_row->node_id
        );
        const auto identity_row = tunnel_adapter.get_advanced_flow_filter_protocol_path_row(
            ProtocolPathStatisticsMode::identity_tree,
            identity_stats_row->node_id
        );
        const auto terminal_row = tunnel_adapter.get_advanced_flow_filter_protocol_path_row(
            ProtocolPathStatisticsMode::terminal_paths,
            terminal_stats_row->node_id
        );
        PFL_REQUIRE(kind_row.has_value());
        PFL_REQUIRE(identity_row.has_value());
        PFL_REQUIRE(terminal_row.has_value());
        PFL_EXPECT(kind_row->selector_mode_id == "kind");
        PFL_EXPECT(identity_row->selector_mode_id == "identity");
        PFL_EXPECT(terminal_row->selector_mode_id == "terminal");
        PFL_EXPECT(identity_row->predicate_text == "EthernetII > IPv4 > UDP > VXLAN(vni=100)");
        PFL_EXPECT(terminal_row->predicate_text ==
            "EthernetII > IPv4 > UDP > VXLAN(vni=100) > EthernetII > IPv4 > TCP");

        const auto identity_snapshot = tunnel_adapter.parse_advanced_flow_filter_structured_document(
            "format_version = 3\n"
            "protocol_path.prefix.include = EthernetII > IPv4 > UDP > VXLAN(vni=100)\n"
        );
        PFL_EXPECT(identity_snapshot.status == FrontendAdvancedFlowFilterStructuredDocumentStatus::ok);
        PFL_REQUIRE(identity_snapshot.document.has_value());
        PFL_REQUIRE(identity_snapshot.document->protocol_path.include.size() == 1U);
        PFL_EXPECT(identity_snapshot.document->protocol_path.include[0].selector_mode_id == identity_row->selector_mode_id);
        PFL_EXPECT(identity_snapshot.document->protocol_path.include[0].predicate_text == identity_row->predicate_text);
        PFL_EXPECT(identity_snapshot.document->protocol_path.include[0].compact_text == identity_row->compact_text);
        PFL_EXPECT(identity_snapshot.document->protocol_path.include[0].full_text == identity_row->full_text);

        auto draft = *tunnel_empty.document;
        draft.protocol_path.enabled = true;
        draft.protocol_path.include = {*kind_row, *identity_row};
        draft.protocol_path.exclude = {*terminal_row};
        const auto applied = tunnel_adapter.apply_advanced_flow_filter_structured_document(
            tunnel_empty.document->canonical_text,
            draft
        );
        PFL_EXPECT(applied.status == FrontendAdvancedFlowFilterStructuredDocumentStatus::ok);
        PFL_REQUIRE(applied.document.has_value());
        PFL_REQUIRE(applied.document->protocol_path.include.size() == 2U);
        PFL_REQUIRE(applied.document->protocol_path.exclude.size() == 1U);
        PFL_EXPECT(applied.document->protocol_path.include[0].predicate_text == kind_row->predicate_text);
        PFL_EXPECT(applied.document->protocol_path.include[1].predicate_text == identity_row->predicate_text);
        PFL_EXPECT(applied.document->protocol_path.exclude[0].predicate_text == terminal_row->predicate_text);

        const auto reparsed = require_parse_success(applied.document->canonical_text);
        PFL_REQUIRE(reparsed.document.configured_spec.protocol_path.include.size() == 2U);
        PFL_REQUIRE(reparsed.document.configured_spec.protocol_path.exclude.size() == 1U);
        PFL_EXPECT(reparsed.document.configured_spec.protocol_path.include[0].match_kind ==
            session_detail::AdvancedFlowFilterProtocolPathMatchKind::path_prefix);
        PFL_EXPECT(reparsed.document.configured_spec.protocol_path.include[1].match_kind ==
            session_detail::AdvancedFlowFilterProtocolPathMatchKind::path_prefix);
        PFL_EXPECT(reparsed.document.configured_spec.protocol_path.exclude[0].match_kind ==
            session_detail::AdvancedFlowFilterProtocolPathMatchKind::exact_path);
        for (const auto& layer : reparsed.document.configured_spec.protocol_path.include[0].layers) {
            PFL_EXPECT(!layer.identifier.has_value());
        }
        PFL_EXPECT(std::any_of(
            reparsed.document.configured_spec.protocol_path.include[1].layers.begin(),
            reparsed.document.configured_spec.protocol_path.include[1].layers.end(),
            [](const auto& layer) { return layer.identifier.has_value(); }
        ));

        const auto applied_query = tunnel_adapter.query_advanced_flows_text(
            applied.document->canonical_text,
            std::nullopt,
            std::nullopt,
            std::nullopt
        );
        PFL_EXPECT(applied_query.status == FrontendAdvancedFlowQueryStatus::ok);
        PFL_EXPECT(applied_query.result_count_before_limit > 0U);
        PFL_EXPECT(applied_query.result_count_before_limit < tunnel_baseline.result_count_before_limit);
    }

    {
        auto draft = *empty.document;
        draft.contains_layer.enabled = true;
        draft.contains_layer.include = {
            make_contains_layer_row("vlan", "any", ""),
            make_contains_layer_row("gtpu", "exact", "0x12345678"),
        };
        draft.contains_layer.exclude = {
            make_contains_layer_row("geneve", "exact", "100"),
        };
        const auto applied = expect_apply_matches_direct(empty.document->canonical_text, draft);
        const auto& reparsed = applied.second;
        PFL_REQUIRE(reparsed.configured_spec.protocol_path.include.size() == 2U);
        PFL_REQUIRE(reparsed.configured_spec.protocol_path.exclude.size() == 1U);
        PFL_EXPECT(reparsed.configured_spec.protocol_path.include[0].match_kind ==
            session_detail::AdvancedFlowFilterProtocolPathMatchKind::contains_layer);
        PFL_EXPECT(reparsed.configured_spec.protocol_path.include[0].layers[0].kind == ProtocolLayerKind::vlan);
        PFL_EXPECT(!reparsed.configured_spec.protocol_path.include[0].layers[0].identifier.has_value());
        PFL_EXPECT(reparsed.configured_spec.protocol_path.include[1].layers[0].kind == ProtocolLayerKind::gtpu);
        PFL_REQUIRE(reparsed.configured_spec.protocol_path.include[1].layers[0].identifier.has_value());
        PFL_EXPECT(reparsed.configured_spec.protocol_path.include[1].layers[0].identifier->value == 0x12345678U);
        PFL_EXPECT(reparsed.configured_spec.protocol_path.exclude[0].layers[0].kind == ProtocolLayerKind::geneve);
        PFL_REQUIRE(reparsed.configured_spec.protocol_path.exclude[0].layers[0].identifier.has_value());
        PFL_EXPECT(reparsed.configured_spec.protocol_path.exclude[0].layers[0].identifier->value == 100U);
    }

    {
        auto draft = *empty.document;
        draft.ports.enabled = true;
        draft.ports.include = {
            make_port_row("either", true, "443", ""),
        };
        const auto invalid = adapter.apply_advanced_flow_filter_structured_document(empty.document->canonical_text, draft);
        PFL_EXPECT(invalid.status == FrontendAdvancedFlowFilterStructuredDocumentStatus::invalid_document_update);
        PFL_REQUIRE(invalid.update_issue.has_value());
        PFL_EXPECT(invalid.update_issue->section_id == "ports");
        PFL_EXPECT(invalid.update_issue->group == "include");
        PFL_EXPECT(invalid.update_issue->row_index == std::optional<std::size_t> {0U});
        PFL_EXPECT(invalid.update_issue->field_id == "secondary_text");
    }

    {
        auto draft = *empty.document;
        draft.ip_addresses.enabled = true;
        draft.ip_addresses.include = {
            make_ip_row("either", true, "192.0.2.0", ""),
        };
        const auto invalid = adapter.apply_advanced_flow_filter_structured_document(empty.document->canonical_text, draft);
        PFL_EXPECT(invalid.status == FrontendAdvancedFlowFilterStructuredDocumentStatus::invalid_document_update);
        PFL_REQUIRE(invalid.update_issue.has_value());
        PFL_EXPECT(invalid.update_issue->section_id == "ip_addresses");
        PFL_EXPECT(invalid.update_issue->group == "include");
        PFL_EXPECT(invalid.update_issue->row_index == std::optional<std::size_t> {0U});
        PFL_EXPECT(invalid.update_issue->field_id == "prefix_text");
    }

    {
        const auto baseline = adapter.parse_advanced_flow_filter_structured_document(
            "format_version = 3\nip.a.include = 192.0.2.60\n");
        PFL_REQUIRE(baseline.document.has_value());
        const auto canonical_text = baseline.document->canonical_text;
        const auto expect_rejected = [&](const FrontendAdvancedFlowFilterIpAddressRowDto& row,
                                         const std::string_view field_id) {
            auto draft = *baseline.document;
            draft.ip_addresses.include = {row};
            const auto invalid = adapter.apply_advanced_flow_filter_structured_document(canonical_text, draft);
            PFL_EXPECT(invalid.status == FrontendAdvancedFlowFilterStructuredDocumentStatus::invalid_document_update);
            PFL_REQUIRE(invalid.update_issue.has_value());
            PFL_EXPECT(invalid.update_issue->section_id == "ip_addresses");
            PFL_EXPECT(invalid.update_issue->group == "include");
            PFL_EXPECT(invalid.update_issue->row_index == std::optional<std::size_t> {0U});
            PFL_EXPECT(invalid.update_issue->field_id == field_id);
            PFL_EXPECT(invalid.update_issue->message.find("comment or line-break") != std::string::npos);
            PFL_REQUIRE(invalid.document.has_value());
            PFL_EXPECT(invalid.document->canonical_text == canonical_text);
            PFL_REQUIRE(invalid.document->ip_addresses.include.size() == 1U);
            PFL_EXPECT(invalid.document->ip_addresses.include[0].address_text == "192.0.2.60");
            PFL_EXPECT(invalid.document->flow_protocol.include.empty());
        };
        expect_rejected(make_ip_row("either", true, "192.0.2.60 #note", "24"), "address_text");
        expect_rejected(make_ip_row("a", false, "192.0.2.60\nflow_protocol.include = udp", ""),
            "address_text");
        expect_rejected(make_ip_row("b", true, "192.0.2.60", "24\r\nflow_protocol.include = udp"),
            "prefix_text");
    }

    {
        auto draft = *empty.document;
        draft.time.enabled = true;
        draft.time.ranges = {
            make_time_row("start", "not-a-timestamp", ""),
            make_time_row("end", "", ""),
            make_time_row("overlap", "", ""),
        };
        const auto invalid = adapter.apply_advanced_flow_filter_structured_document(empty.document->canonical_text, draft);
        PFL_EXPECT(invalid.status == FrontendAdvancedFlowFilterStructuredDocumentStatus::invalid_document_update);
        PFL_REQUIRE(invalid.update_issue.has_value());
        PFL_EXPECT(invalid.update_issue->section_id == "time");
        PFL_EXPECT(invalid.update_issue->group == "start");
        PFL_EXPECT(invalid.update_issue->row_index == std::optional<std::size_t> {0U});
        PFL_EXPECT(invalid.update_issue->field_id == "from_text");
    }

    {
        auto draft = *empty.document;
        draft.time.enabled = true;
        draft.time.ranges = {
            make_time_row("start", "2026-08-27T14:35:00Z", "2026-08-27T14:32:17Z"),
            make_time_row("end", "", ""),
            make_time_row("overlap", "", ""),
        };
        const auto invalid = adapter.apply_advanced_flow_filter_structured_document(empty.document->canonical_text, draft);
        PFL_EXPECT(invalid.status == FrontendAdvancedFlowFilterStructuredDocumentStatus::invalid_document_update);
        PFL_REQUIRE(invalid.update_issue.has_value());
        PFL_EXPECT(invalid.update_issue->section_id == "time");
        PFL_EXPECT(invalid.update_issue->group == "start");
        PFL_EXPECT(invalid.update_issue->row_index == std::optional<std::size_t> {0U});
        PFL_EXPECT(invalid.update_issue->field_id == "to_text");
        PFL_EXPECT(invalid.update_issue->message == "Time From must be less than or equal to To.");
    }

    {
        auto draft = *empty.document;
        draft.time.enabled = true;
        draft.time.ranges = {
            make_time_row("start", "", ""),
            make_time_row("end", "2026-08-27T14:35:00Z", "2026-08-27T14:32:17Z"),
            make_time_row("overlap", "", ""),
        };
        const auto invalid = adapter.apply_advanced_flow_filter_structured_document(empty.document->canonical_text, draft);
        PFL_EXPECT(invalid.status == FrontendAdvancedFlowFilterStructuredDocumentStatus::invalid_document_update);
        PFL_REQUIRE(invalid.update_issue.has_value());
        PFL_EXPECT(invalid.update_issue->section_id == "time");
        PFL_EXPECT(invalid.update_issue->group == "end");
        PFL_EXPECT(invalid.update_issue->row_index == std::optional<std::size_t> {1U});
        PFL_EXPECT(invalid.update_issue->field_id == "to_text");
        PFL_EXPECT(invalid.update_issue->message == "Time From must be less than or equal to To.");
    }

    {
        auto draft = *empty.document;
        draft.time.enabled = true;
        draft.time.ranges = {
            make_time_row("start", "", ""),
            make_time_row("end", "", ""),
            make_time_row("overlap", "2026-08-27T14:36:00Z", "2026-08-27T14:33:00Z"),
        };
        const auto invalid = adapter.apply_advanced_flow_filter_structured_document(empty.document->canonical_text, draft);
        PFL_EXPECT(invalid.status == FrontendAdvancedFlowFilterStructuredDocumentStatus::invalid_document_update);
        PFL_REQUIRE(invalid.update_issue.has_value());
        PFL_EXPECT(invalid.update_issue->section_id == "time");
        PFL_EXPECT(invalid.update_issue->group == "overlap");
        PFL_EXPECT(invalid.update_issue->row_index == std::optional<std::size_t> {2U});
        PFL_EXPECT(invalid.update_issue->field_id == "to_text");
        PFL_EXPECT(invalid.update_issue->message == "Time From must be less than or equal to To.");
    }

    {
        auto draft = *empty.document;
        draft.time.enabled = true;
        draft.time.ranges = {
            make_time_row("start", "2026-08-27T14:32:17Z", "2026-08-27T14:32:17Z"),
            make_time_row("end", "", ""),
            make_time_row("overlap", "", ""),
        };
        const auto updated = adapter.apply_advanced_flow_filter_structured_document(empty.document->canonical_text, draft);
        PFL_EXPECT(updated.status == FrontendAdvancedFlowFilterStructuredDocumentStatus::ok);
        PFL_REQUIRE(updated.document.has_value());
        const auto reparsed = require_parse_success(updated.document->canonical_text);
        PFL_REQUIRE(reparsed.document.configured_spec.time.start_us.has_value());
        PFL_EXPECT(reparsed.document.configured_spec.time.start_us->min == reparsed.document.configured_spec.time.start_us->max);
    }

    {
        auto draft = *empty.document;
        draft.traffic.enabled = true;
        draft.traffic.directional_packets = {
            make_traffic_row("a_to_b_packets", "count", "10", "9"),
            make_traffic_row("b_to_a_packets", "count", "", ""),
        };
        const auto invalid = adapter.apply_advanced_flow_filter_structured_document(empty.document->canonical_text, draft);
        PFL_EXPECT(invalid.status == FrontendAdvancedFlowFilterStructuredDocumentStatus::invalid_document_update);
        PFL_REQUIRE(invalid.update_issue.has_value());
        PFL_EXPECT(invalid.update_issue->section_id == "traffic");
        PFL_EXPECT(invalid.update_issue->group == "traffic");
        PFL_EXPECT(invalid.update_issue->value_id == "a_to_b_packets");
        PFL_EXPECT(invalid.update_issue->field_id == "max_text");
    }

    {
        auto draft = *empty.document;
        draft.contains_layer.enabled = true;
        draft.contains_layer.include = {
            make_contains_layer_row("vlan", "exact", ""),
        };
        const auto invalid = adapter.apply_advanced_flow_filter_structured_document(empty.document->canonical_text, draft);
        PFL_EXPECT(invalid.status == FrontendAdvancedFlowFilterStructuredDocumentStatus::invalid_document_update);
        PFL_REQUIRE(invalid.update_issue.has_value());
        PFL_EXPECT(invalid.update_issue->section_id == "contains_layer");
        PFL_EXPECT(invalid.update_issue->group == "include");
        PFL_EXPECT(invalid.update_issue->row_index == std::optional<std::size_t> {0U});
        PFL_EXPECT(invalid.update_issue->field_id == "value");
    }

    {
        auto draft = *empty.document;
        draft.contains_layer.enabled = true;
        draft.contains_layer.include = {
            make_contains_layer_row("bogus", "any", ""),
        };
        const auto invalid = adapter.apply_advanced_flow_filter_structured_document(empty.document->canonical_text, draft);
        PFL_EXPECT(invalid.status == FrontendAdvancedFlowFilterStructuredDocumentStatus::invalid_document_update);
        PFL_REQUIRE(invalid.update_issue.has_value());
        PFL_EXPECT(invalid.update_issue->section_id == "contains_layer");
        PFL_EXPECT(invalid.update_issue->field_id == "layer");
    }

    {
        auto draft = *empty.document;
        draft.contains_layer.enabled = true;
        draft.contains_layer.include = {
            make_contains_layer_row("vlan", "bogus", ""),
        };
        const auto invalid = adapter.apply_advanced_flow_filter_structured_document(empty.document->canonical_text, draft);
        PFL_EXPECT(invalid.status == FrontendAdvancedFlowFilterStructuredDocumentStatus::invalid_document_update);
        PFL_REQUIRE(invalid.update_issue.has_value());
        PFL_EXPECT(invalid.update_issue->section_id == "contains_layer");
        PFL_EXPECT(invalid.update_issue->group == "include");
        PFL_EXPECT(invalid.update_issue->row_index == std::optional<std::size_t> {0U});
        PFL_EXPECT(invalid.update_issue->field_id == "mode");
    }

    {
        auto draft = *empty.document;
        draft.contains_layer.enabled = true;
        draft.contains_layer.include = {
            make_contains_layer_row("gtpu", "exact", "not-a-number"),
        };
        const auto invalid = adapter.apply_advanced_flow_filter_structured_document(empty.document->canonical_text, draft);
        PFL_EXPECT(invalid.status == FrontendAdvancedFlowFilterStructuredDocumentStatus::invalid_document_update);
        PFL_REQUIRE(invalid.update_issue.has_value());
        PFL_EXPECT(invalid.update_issue->section_id == "contains_layer");
        PFL_EXPECT(invalid.update_issue->group == "include");
        PFL_EXPECT(invalid.update_issue->row_index == std::optional<std::size_t> {0U});
        PFL_EXPECT(invalid.update_issue->field_id == "value");
    }

    {
        auto draft = *empty.document;
        draft.contains_layer.enabled = true;
        draft.contains_layer.include = {
            make_contains_layer_row("vlan", "exact", "4096"),
        };
        const auto invalid = adapter.apply_advanced_flow_filter_structured_document(empty.document->canonical_text, draft);
        PFL_EXPECT(invalid.status == FrontendAdvancedFlowFilterStructuredDocumentStatus::invalid_document_update);
        PFL_REQUIRE(invalid.update_issue.has_value());
        PFL_EXPECT(invalid.update_issue->section_id == "contains_layer");
        PFL_EXPECT(invalid.update_issue->group == "include");
        PFL_EXPECT(invalid.update_issue->row_index == std::optional<std::size_t> {0U});
        PFL_EXPECT(invalid.update_issue->field_id == "value");
    }

    {
        const auto disabled = adapter.update_advanced_flow_filter_structured_section(
            empty.document->canonical_text,
            "flow_protocol",
            false,
            {"udp"},
            {}
        );
        PFL_EXPECT(disabled.status == FrontendAdvancedFlowFilterStructuredDocumentStatus::ok);
        PFL_REQUIRE(disabled.document.has_value());
        PFL_EXPECT(disabled.document->flow_protocol.enabled == false);
        PFL_EXPECT(disabled.document->flow_protocol.include == std::vector<std::string>({"udp"}));
        PFL_EXPECT(disabled.configured_rule_count == 1U);
        PFL_EXPECT(disabled.active_rule_count == 0U);
        const auto from_text =
            adapter.query_advanced_flows_text(disabled.document->canonical_text, std::nullopt, std::nullopt, std::nullopt);
        PFL_EXPECT(from_text.status == FrontendAdvancedFlowQueryStatus::ok);
        PFL_EXPECT(from_text.configured_rule_count == 1U);
        PFL_EXPECT(from_text.active_rule_count == 0U);
        expect_indices_equal(from_text.ordered_flow_indices, baseline.ordered_flow_indices);
    }

    {
        const std::string text =
            "format_version = 3\n"
            "packet_count.min = 2\n"
            "service.state.include = known\n";
        const auto updated = adapter.update_advanced_flow_filter_structured_section(
            text,
            "address_family",
            true,
            {"ipv4"},
            {}
        );
        PFL_EXPECT(updated.status == FrontendAdvancedFlowFilterStructuredDocumentStatus::ok);
        PFL_REQUIRE(updated.document.has_value());
        PFL_EXPECT(updated.document->has_unsupported_configured_sections == false);
        const auto reparsed = require_parse_success(updated.document->canonical_text);
        PFL_REQUIRE(reparsed.document.configured_spec.aggregate.packet_count.has_value());
        PFL_REQUIRE(reparsed.document.configured_spec.service.include.size() == 1U);
        PFL_EXPECT(reparsed.document.configured_spec.service.include.front().kind == AdvancedFlowFilterServicePredicateKind::known);
        PFL_EXPECT((reparsed.document.configured_spec.address_family.include == std::vector<FlowAddressFamily> {
            FlowAddressFamily::ipv4
        }));
        PFL_EXPECT(updated.document->canonical_text.find("packet_count.min = 2") != std::string::npos);
        PFL_EXPECT(updated.document->canonical_text.find("service.state.include = known") != std::string::npos);
    }

    {
        const std::string text =
            "format_version = 3\n"
            "section.ports.enabled = false\n"
            "port.either.include = 443\n"
            "port.b.exclude = 1-1023\n";
        const auto parsed_with_ports = adapter.parse_advanced_flow_filter_structured_document(text);
        PFL_EXPECT(parsed_with_ports.status == FrontendAdvancedFlowFilterStructuredDocumentStatus::ok);
        PFL_REQUIRE(parsed_with_ports.document.has_value());
        auto draft = *parsed_with_ports.document;
        draft.address_family.include = {"ipv4"};
        draft.ports.include.clear();
        draft.ports.exclude.clear();
        const auto updated = adapter.apply_advanced_flow_filter_structured_document(text, draft);
        PFL_EXPECT(updated.status == FrontendAdvancedFlowFilterStructuredDocumentStatus::ok);
        PFL_REQUIRE(updated.document.has_value());
        PFL_EXPECT(updated.document->ports.enabled == false);
        PFL_REQUIRE(updated.document->ports.include.size() == 1U);
        PFL_REQUIRE(updated.document->ports.exclude.size() == 1U);
        PFL_EXPECT(updated.document->ports.include[0].primary_text == "443");
        PFL_EXPECT(updated.document->canonical_text.find("port.either.include = 443") != std::string::npos);
        PFL_EXPECT(updated.document->canonical_text.find("port.b.exclude = 1-1023") != std::string::npos);
    }

    {
        const std::string text =
            "format_version = 3\n"
            "section.ip_addresses.enabled = false\n"
            "ip.either.include = 10.0.0.0/8\n"
            "ip.b.exclude = 2001:db8::/32\n";
        const auto parsed_with_ips = adapter.parse_advanced_flow_filter_structured_document(text);
        PFL_EXPECT(parsed_with_ips.status == FrontendAdvancedFlowFilterStructuredDocumentStatus::ok);
        PFL_REQUIRE(parsed_with_ips.document.has_value());
        auto draft = *parsed_with_ips.document;
        draft.flow_protocol.include = {"udp"};
        draft.ip_addresses.include.clear();
        draft.ip_addresses.exclude.clear();
        const auto updated = adapter.apply_advanced_flow_filter_structured_document(text, draft);
        PFL_EXPECT(updated.status == FrontendAdvancedFlowFilterStructuredDocumentStatus::ok);
        PFL_REQUIRE(updated.document.has_value());
        PFL_EXPECT(updated.document->ip_addresses.enabled == false);
        PFL_REQUIRE(updated.document->ip_addresses.include.size() == 1U);
        PFL_REQUIRE(updated.document->ip_addresses.exclude.size() == 1U);
        PFL_EXPECT(updated.document->ip_addresses.include[0].prefix_text == "8");
        PFL_EXPECT(updated.document->canonical_text.find("ip.either.include = 10.0.0.0/8") != std::string::npos);
        PFL_EXPECT(updated.document->canonical_text.find("ip.b.exclude = 2001:0db8:0000:0000:0000:0000:0000:0000/32") != std::string::npos);
    }

    {
        const std::string text =
            "format_version = 3\n"
            "section.time.enabled = false\n"
            "section.traffic.enabled = false\n"
            "traffic.packet_distribution.include = balanced\n"
            "traffic.a_to_b.packet_count.min = 10\n"
            "traffic.b_to_a.original_bytes.max = 1MiB\n"
            "original_bytes.min = 4MiB\n"
            "time.duration.max = 2m\n";
        const auto parsed_with_traffic = adapter.parse_advanced_flow_filter_structured_document(text);
        PFL_EXPECT(parsed_with_traffic.status == FrontendAdvancedFlowFilterStructuredDocumentStatus::ok);
        PFL_REQUIRE(parsed_with_traffic.document.has_value());
        auto draft = *parsed_with_traffic.document;
        draft.address_family.include = {"ipv4"};
        draft.traffic.packet_distribution.include.clear();
        draft.traffic.primary.clear();
        draft.traffic.directional_packets.clear();
        draft.traffic.directional_original_bytes.clear();
        draft.traffic.additional.clear();
        const auto updated = adapter.apply_advanced_flow_filter_structured_document(text, draft);
        PFL_EXPECT(updated.status == FrontendAdvancedFlowFilterStructuredDocumentStatus::ok);
        PFL_REQUIRE(updated.document.has_value());
        PFL_EXPECT(updated.document->time.enabled == false);
        PFL_EXPECT(updated.document->traffic.enabled == false);
        PFL_EXPECT(updated.document->traffic.packet_distribution.include == std::vector<std::string>({"balanced"}));
        PFL_EXPECT(updated.document->canonical_text.find("traffic.a_to_b.packet_count.min = 10") != std::string::npos);
        PFL_EXPECT(updated.document->canonical_text.find("traffic.b_to_a.original_bytes.max = 1MiB") != std::string::npos);
        PFL_EXPECT(updated.document->canonical_text.find("original_bytes.min = 4MiB") != std::string::npos);
        PFL_EXPECT(updated.document->canonical_text.find("time.duration.max = 2m") != std::string::npos);
    }

    {
        const std::string text =
            "format_version = 3\n"
            "section.service.enabled = false\n"
            "service.state.include = unknown\n"
            "service.contains.ci.include = \"youtube\"\n";
        const auto parsed_with_service = adapter.parse_advanced_flow_filter_structured_document(text);
        PFL_EXPECT(parsed_with_service.status == FrontendAdvancedFlowFilterStructuredDocumentStatus::ok);
        PFL_REQUIRE(parsed_with_service.document.has_value());
        auto draft = *parsed_with_service.document;
        draft.flow_protocol.include = {"udp"};
        draft.service.include_text.clear();
        const auto updated = adapter.apply_advanced_flow_filter_structured_document(text, draft);
        PFL_EXPECT(updated.status == FrontendAdvancedFlowFilterStructuredDocumentStatus::ok);
        PFL_REQUIRE(updated.document.has_value());
        PFL_EXPECT(updated.document->service.enabled == false);
        PFL_EXPECT(updated.document->service.include_unrecognized == true);
        PFL_EXPECT(updated.document->canonical_text.find("service.state.include = unknown") != std::string::npos);
        PFL_EXPECT(updated.document->canonical_text.find("service.contains.ci.include = \"youtube\"") != std::string::npos);
    }

    {
        const std::string text =
            "format_version = 3\n"
            "section.protocol_path.enabled = false\n"
            "protocol_path.prefix.include = EthernetII > IPv4 > UDP > Geneve(vni=100)\n"
            "protocol_path.exact.exclude = EthernetII > IPv4 > TCP\n";
        const auto parsed_with_protocol_path = adapter.parse_advanced_flow_filter_structured_document(text);
        PFL_EXPECT(parsed_with_protocol_path.status == FrontendAdvancedFlowFilterStructuredDocumentStatus::ok);
        PFL_REQUIRE(parsed_with_protocol_path.document.has_value());
        auto draft = *parsed_with_protocol_path.document;
        draft.address_family.include = {"ipv4"};
        draft.protocol_path.include.clear();
        draft.protocol_path.exclude.clear();
        const auto updated = adapter.apply_advanced_flow_filter_structured_document(text, draft);
        PFL_EXPECT(updated.status == FrontendAdvancedFlowFilterStructuredDocumentStatus::ok);
        PFL_REQUIRE(updated.document.has_value());
        PFL_EXPECT(updated.document->protocol_path.enabled == false);
        PFL_REQUIRE(updated.document->protocol_path.include.size() == 1U);
        PFL_REQUIRE(updated.document->protocol_path.exclude.size() == 1U);
        PFL_EXPECT(updated.document->canonical_text.find("protocol_path.prefix.include = EthernetII > IPv4 > UDP > Geneve(vni=100)") != std::string::npos);
        PFL_EXPECT(updated.document->canonical_text.find("protocol_path.exact.exclude = EthernetII > IPv4 > TCP") != std::string::npos);
    }

    {
        const std::string text =
            "format_version = 3\n"
            "section.contains_layer.enabled = false\n"
            "protocol_path.contains.include = GTP-U(teid=0x12345678)\n";
        const auto parsed_with_contains = adapter.parse_advanced_flow_filter_structured_document(text);
        PFL_EXPECT(parsed_with_contains.status == FrontendAdvancedFlowFilterStructuredDocumentStatus::ok);
        PFL_REQUIRE(parsed_with_contains.document.has_value());
        auto draft = *parsed_with_contains.document;
        draft.flow_protocol.include = {"udp"};
        draft.contains_layer.include.clear();
        const auto updated = adapter.apply_advanced_flow_filter_structured_document(text, draft);
        PFL_EXPECT(updated.status == FrontendAdvancedFlowFilterStructuredDocumentStatus::ok);
        PFL_REQUIRE(updated.document.has_value());
        PFL_EXPECT(updated.document->contains_layer.enabled == false);
        PFL_REQUIRE(updated.document->contains_layer.include.size() == 1U);
        PFL_EXPECT(updated.document->canonical_text.find("protocol_path.contains.include = GTP-U(teid=0x12345678)") != std::string::npos);
    }

    {
        const auto invalid = adapter.update_advanced_flow_filter_structured_section(
            empty.document->canonical_text,
            "flow_protocol",
            true,
            {"tcpish"},
            {}
        );
        PFL_EXPECT(invalid.status == FrontendAdvancedFlowFilterStructuredDocumentStatus::invalid_document_update);
        PFL_REQUIRE(invalid.update_issue.has_value());
        PFL_EXPECT(invalid.update_issue->section_id == "flow_protocol");
        PFL_EXPECT(invalid.update_issue->group == "include");
        PFL_EXPECT(invalid.update_issue->value_id == "tcpish");
    }

    {
        auto draft = *empty.document;
        draft.traffic.enabled = true;
        draft.traffic.primary = {
            make_traffic_row("packets", "bogus", "1", ""),
            make_traffic_row("original_bytes", "KiB", "", ""),
            make_traffic_row("captured_bytes", "KiB", "", ""),
        };
        draft.time.enabled = true;
        draft.time.duration = make_traffic_row("duration", "bogus", "1", "");
        const auto invalid = adapter.apply_advanced_flow_filter_structured_document(empty.document->canonical_text, draft);
        PFL_EXPECT(invalid.status == FrontendAdvancedFlowFilterStructuredDocumentStatus::invalid_document_update);
        PFL_REQUIRE(invalid.update_issue.has_value());
        PFL_EXPECT(invalid.update_issue->section_id == "time");
        PFL_EXPECT(invalid.update_issue->field_id == "unit_id");
    }

    {
        const auto default_workflow = adapter.get_advanced_flow_filter_document_workflow_state();
        PFL_EXPECT(default_workflow.is_file_backed == false);
        PFL_EXPECT(default_workflow.display_name == "Custom filter");
        PFL_EXPECT(default_workflow.has_unsaved_changes == false);
        PFL_EXPECT(default_workflow.has_unsaved_configuration == false);
        PFL_EXPECT(default_workflow.clear_available == false);
        PFL_EXPECT(default_workflow.canonical_text == "format_version = 3\n");

        const auto custom_workflow = adapter.apply_advanced_flow_filter_document_text(
            "format_version = 3\n"
            "flow_protocol.include = tcp\n"
        );
        PFL_EXPECT(custom_workflow.is_file_backed == false);
        PFL_EXPECT(custom_workflow.display_name == "Custom filter");
        PFL_EXPECT(custom_workflow.has_unsaved_changes == false);
        PFL_EXPECT(custom_workflow.has_unsaved_configuration == true);
        PFL_EXPECT(custom_workflow.clear_available == true);
        PFL_EXPECT(custom_workflow.canonical_text.find("flow_protocol.include = tcp") != std::string::npos);

        const auto saved_workflow = adapter.accept_saved_advanced_flow_filter_document_text(
            custom_workflow.canonical_text,
            std::filesystem::path {"filters/current.filter"}
        );
        PFL_EXPECT(saved_workflow.is_file_backed == true);
        PFL_EXPECT(saved_workflow.display_name == "current");
        PFL_EXPECT(saved_workflow.source_path.find("current.filter") != std::string::npos);
        PFL_EXPECT(saved_workflow.has_unsaved_changes == false);
        PFL_EXPECT(saved_workflow.has_unsaved_configuration == false);
        PFL_EXPECT(saved_workflow.can_clear_unsaved_changes == false);

        const auto dirty_workflow = adapter.apply_advanced_flow_filter_document_text(
            "format_version = 3\n"
            "flow_protocol.include = udp\n"
        );
        PFL_EXPECT(dirty_workflow.is_file_backed == true);
        PFL_EXPECT(dirty_workflow.display_name == "current *");
        PFL_EXPECT(dirty_workflow.has_unsaved_changes == true);
        PFL_EXPECT(dirty_workflow.has_unsaved_configuration == true);
        PFL_EXPECT(dirty_workflow.can_clear_unsaved_changes == true);
        PFL_EXPECT(dirty_workflow.canonical_text.find("flow_protocol.include = udp") != std::string::npos);

        const auto reverted_workflow = adapter.clear_advanced_flow_filter_unsaved_changes();
        PFL_EXPECT(reverted_workflow.is_file_backed == true);
        PFL_EXPECT(reverted_workflow.display_name == "current");
        PFL_EXPECT(reverted_workflow.has_unsaved_changes == false);
        PFL_EXPECT(reverted_workflow.has_unsaved_configuration == false);
        PFL_EXPECT(reverted_workflow.can_clear_unsaved_changes == false);
        PFL_EXPECT(reverted_workflow.canonical_text == saved_workflow.canonical_text);

        const auto clean_file_backed_cleared = adapter.clear_advanced_flow_filter_document();
        PFL_EXPECT(clean_file_backed_cleared.is_file_backed == false);
        PFL_EXPECT(clean_file_backed_cleared.display_name == "Custom filter");
        PFL_EXPECT(clean_file_backed_cleared.source_path.empty());
        PFL_EXPECT(clean_file_backed_cleared.has_unsaved_changes == false);
        PFL_EXPECT(clean_file_backed_cleared.has_unsaved_configuration == false);
        PFL_EXPECT(clean_file_backed_cleared.clear_available == false);
        PFL_EXPECT(clean_file_backed_cleared.configured_rule_count == 0U);
        PFL_EXPECT(clean_file_backed_cleared.active_rule_count == 0U);
        PFL_EXPECT(clean_file_backed_cleared.canonical_text == "format_version = 3\n");

        const auto saved_default_workflow = adapter.accept_saved_advanced_flow_filter_document_text(
            "format_version = 3\n",
            std::filesystem::path {"filters/default.filter"}
        );
        PFL_EXPECT(saved_default_workflow.is_file_backed == true);
        PFL_EXPECT(saved_default_workflow.display_name == "default");
        PFL_EXPECT(saved_default_workflow.has_unsaved_changes == false);
        PFL_EXPECT(saved_default_workflow.has_unsaved_configuration == false);
        PFL_EXPECT(saved_default_workflow.clear_available == false);
        PFL_EXPECT(saved_default_workflow.canonical_text == "format_version = 3\n");

        const auto saved_default_cleared = adapter.clear_advanced_flow_filter_document();
        PFL_EXPECT(saved_default_cleared.is_file_backed == false);
        PFL_EXPECT(saved_default_cleared.display_name == "Custom filter");
        PFL_EXPECT(saved_default_cleared.source_path.empty());
        PFL_EXPECT(saved_default_cleared.has_unsaved_changes == false);
        PFL_EXPECT(saved_default_cleared.has_unsaved_configuration == false);
        PFL_EXPECT(saved_default_cleared.clear_available == false);
        PFL_EXPECT(saved_default_cleared.configured_rule_count == 0U);
        PFL_EXPECT(saved_default_cleared.active_rule_count == 0U);
        PFL_EXPECT(saved_default_cleared.canonical_text == "format_version = 3\n");

        const auto enabled_state_only_workflow = adapter.apply_advanced_flow_filter_document_text(
            "format_version = 3\n"
            "section.ports.enabled = false\n"
        );
        PFL_EXPECT(enabled_state_only_workflow.is_file_backed == false);
        PFL_EXPECT(enabled_state_only_workflow.has_unsaved_changes == false);
        PFL_EXPECT(enabled_state_only_workflow.has_unsaved_configuration == true);
        PFL_EXPECT(enabled_state_only_workflow.clear_available == true);
        PFL_EXPECT(enabled_state_only_workflow.configured_rule_count == 0U);
        PFL_EXPECT(enabled_state_only_workflow.active_rule_count == 0U);

        const auto enabled_state_only_cleared = adapter.clear_advanced_flow_filter_document();
        PFL_EXPECT(enabled_state_only_cleared.is_file_backed == false);
        PFL_EXPECT(enabled_state_only_cleared.display_name == "Custom filter");
        PFL_EXPECT(enabled_state_only_cleared.source_path.empty());
        PFL_EXPECT(enabled_state_only_cleared.has_unsaved_changes == false);
        PFL_EXPECT(enabled_state_only_cleared.has_unsaved_configuration == false);
        PFL_EXPECT(enabled_state_only_cleared.clear_available == false);
        PFL_EXPECT(enabled_state_only_cleared.configured_rule_count == 0U);
        PFL_EXPECT(enabled_state_only_cleared.active_rule_count == 0U);
        PFL_EXPECT(enabled_state_only_cleared.canonical_text == "format_version = 3\n");

        const auto saved_again = adapter.accept_saved_advanced_flow_filter_document_text(
            custom_workflow.canonical_text,
            std::filesystem::path {"filters/current.filter"}
        );
        PFL_EXPECT(saved_again.is_file_backed == true);
        PFL_EXPECT(saved_again.has_unsaved_changes == false);

        const auto dirty_again = adapter.apply_advanced_flow_filter_document_text(
            "format_version = 3\n"
            "flow_protocol.include = udp\n"
        );
        PFL_EXPECT(dirty_again.is_file_backed == true);
        PFL_EXPECT(dirty_again.has_unsaved_changes == true);
        PFL_EXPECT(dirty_again.has_unsaved_configuration == true);

        const auto dirty_file_backed_cleared = adapter.clear_advanced_flow_filter_document();
        PFL_EXPECT(dirty_file_backed_cleared.is_file_backed == false);
        PFL_EXPECT(dirty_file_backed_cleared.display_name == "Custom filter");
        PFL_EXPECT(dirty_file_backed_cleared.source_path.empty());
        PFL_EXPECT(dirty_file_backed_cleared.has_unsaved_changes == false);
        PFL_EXPECT(dirty_file_backed_cleared.has_unsaved_configuration == false);
        PFL_EXPECT(dirty_file_backed_cleared.clear_available == false);
        PFL_EXPECT(dirty_file_backed_cleared.configured_rule_count == 0U);
        PFL_EXPECT(dirty_file_backed_cleared.active_rule_count == 0U);
        PFL_EXPECT(dirty_file_backed_cleared.canonical_text == "format_version = 3\n");

        const auto default_cleared = adapter.clear_advanced_flow_filter_document();
        PFL_EXPECT(default_cleared.is_file_backed == false);
        PFL_EXPECT(default_cleared.display_name == "Custom filter");
        PFL_EXPECT(default_cleared.source_path.empty());
        PFL_EXPECT(default_cleared.has_unsaved_changes == false);
        PFL_EXPECT(default_cleared.has_unsaved_configuration == false);
        PFL_EXPECT(default_cleared.clear_available == false);
        PFL_EXPECT(default_cleared.configured_rule_count == 0U);
        PFL_EXPECT(default_cleared.active_rule_count == 0U);
        PFL_EXPECT(default_cleared.canonical_text == "format_version = 3\n");
    }
}

}  // namespace

void run_advanced_flow_filter_tests() {
    run_port_bitmap_tests();
    run_protocol_and_candidate_scope_tests();
    run_protocol_path_tests();
    run_port_and_aggregate_tests();
    run_directionality_and_service_tests();
    run_directional_traffic_tests();
    run_address_family_tests();
    run_address_and_version_tests();
    run_document_model_tests();
    run_index_roundtrip_tests();
    run_text_format_tests();
    run_metadata_only_evaluation_tests();
    run_frontend_text_query_tests();
    run_non_terminal_ip_text_filter_tests();
    run_non_terminal_ip_frontend_query_tests();
    run_non_terminal_ip_index_roundtrip_tests();
    run_non_terminal_ip_import_settings_tests();
    run_frontend_structured_document_tests();
}

}  // namespace pfl::tests
