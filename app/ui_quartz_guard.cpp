/*
 * Copyright (C) 2026 mein9
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2, or (at your option)
 * any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; see the file COPYING.  If not, write to
 * the Free Software Foundation, Inc., 51 Franklin Street,
 * Boston, MA 02110-1301, USA.
 */

#include "ui_quartz_guard.hpp"
#include "baseband_api.hpp"
#include "lpc43xx_cpp.hpp"
#include "portapack.hpp"
#include "portapack_shared_memory.hpp"
#include "string_format.hpp"
#include "ui/ui_font_fixed_5x8.hpp"
#include "ui/ui_font_fixed_8x16.hpp"

#include <cstring>

using namespace portapack;

namespace ui::external_app::quartz_guard {

static uint64_t channel_to_freq_hz(uint8_t ch) {
    switch (ch) {
        case 37:
            return 2402000000ull;
        case 38:
            return 2426000000ull;
        case 39:
            return 2480000000ull;
        default:
            return 2402000000ull;
    }
}

static int32_t ch_idx_to_mhz(uint8_t idx) {
    switch (idx) {
        case 0:
            return 2402;
        case 1:
            return 2426;
        case 2:
            return 2480;
        default:
            return 2402;
    }
}

static void send_btlerx_channel(uint8_t ch) {
    const BTLERxConfigureMessage message{ch};
    shared_memory.baseband_message = &message;
    lpc43xx::creg::m0apptxevent::assert_event();
    while (shared_memory.baseband_message) {
        /* wait for M4 baseband */
    }
}

static bool mac_equal(const uint8_t a[6], const uint8_t b[6]) {
    for (int i = 0; i < 6; i++) {
        if (a[i] != b[i]) return false;
    }
    return true;
}

static uint32_t fnv1a_hash(const uint8_t* data, uint8_t len) {
    uint32_t h = 2166136261u;
    for (uint8_t i = 0; i < len; i++) {
        h ^= data[i];
        h *= 16777619u;
    }
    return h;
}

static void format_short_mac(const uint8_t mac[6], char out[13]) {
    static constexpr char HEX[] = "0123456789ABCDEF";
    int p = 0;
    for (int i = 0; i < 6; i++) {
        out[p++] = HEX[(mac[i] >> 4) & 0x0F];
        out[p++] = HEX[mac[i] & 0x0F];
    }
    out[p] = '\0';
}

static void format_signed_tenth(char* buf, size_t max_len, int32_t cppm) {
    if (max_len < 8) return;
    const int32_t dppm = (cppm >= 0) ? ((cppm + 5) / 10) : ((cppm - 5) / 10);
    const bool neg = (dppm < 0);
    const int32_t abs_d = neg ? -dppm : dppm;
    const int32_t whole = abs_d / 10;
    const int32_t frac = abs_d % 10;

    size_t pos = 0;
    buf[pos++] = neg ? '-' : '+';
    if (whole >= 100 && pos + 3 < max_len) {
        buf[pos++] = static_cast<char>('0' + (whole / 100) % 10);
        buf[pos++] = static_cast<char>('0' + (whole / 10) % 10);
        buf[pos++] = static_cast<char>('0' + (whole % 10));
    } else if (whole >= 10 && pos + 2 < max_len) {
        buf[pos++] = static_cast<char>('0' + (whole / 10) % 10);
        buf[pos++] = static_cast<char>('0' + (whole % 10));
    } else if (pos + 1 < max_len) {
        buf[pos++] = static_cast<char>('0' + (whole % 10));
    }
    if (pos + 2 < max_len) {
        buf[pos++] = '.';
        buf[pos++] = static_cast<char>('0' + frac);
    }
    buf[pos] = '\0';
}

static void format_flags_compact(uint8_t flags, char out[8]) {
    int p = 0;
    if (flags & FLAG_JMP) out[p++] = 'J';
    if (flags & FLAG_JIT) out[p++] = 'V';
    if (flags & FLAG_CHX) out[p++] = 'C';
    if (flags & FLAG_DRF) out[p++] = 'D';
    if (flags & FLAG_AM)  out[p++] = 'A';
    if (flags & FLAG_DEV) out[p++] = 'M';
    if (flags & FLAG_CLN) out[p++] = 'X';
    if (p == 0) out[p++] = '-';
    out[p] = '\0';
}

static void format_flags_words(uint8_t flags, std::string& out) {
    if (flags == 0) {
        out += "CLEAN";
        return;
    }
    bool first = true;
    auto add = [&](const char* tag) {
        if (!first) out += ' ';
        out += tag;
        first = false;
    };
    if (flags & FLAG_JMP) add("JMP");
    if (flags & FLAG_JIT) add("JIT");
    if (flags & FLAG_CHX) add("CHX");
    if (flags & FLAG_DRF) add("DRF");
    if (flags & FLAG_AM)  add("AM");
    if (flags & FLAG_DEV) add("DEV");
    if (flags & FLAG_CLN) add("CLN");
}

static Color score_color(uint8_t sus) {
    if (sus >= 50) return Color::red();
    if (sus >= 25) return Color::orange();
    return Color::green();
}

// ============================================================================
// QuartzGuardWidget (Threat Table + Live CFO Sparkline)
// ============================================================================

QuartzGuardWidget::QuartzGuardWidget(Rect parent_rect, GuardDevice* devices, QuartzGuardView* owner)
    : Widget{parent_rect},
      devices_{devices},
      owner_{owner} {
    set_focusable(true);
}

void QuartzGuardWidget::update_view(const int8_t* order, int count, int selected_rank, uint32_t now_tick) {
    count_ = (count > static_cast<int>(MAX_DEVICES)) ? static_cast<int>(MAX_DEVICES) : count;
    for (int i = 0; i < count_; i++) {
        order_[i] = order[i];
    }
    selected_rank_ = selected_rank;
    now_tick_ = now_tick;

    if (selected_rank_ < scroll_top_) {
        scroll_top_ = selected_rank_;
    } else if (selected_rank_ >= scroll_top_ + VISIBLE_ROWS) {
        scroll_top_ = selected_rank_ - VISIBLE_ROWS + 1;
    }
    if (scroll_top_ < 0) scroll_top_ = 0;
    set_dirty();
}

void QuartzGuardWidget::paint(Painter& painter) {
    const Rect sr = screen_rect();
    const int16_t ox = sr.left();
    const int16_t oy = sr.top();

    painter.fill_rectangle(sr, Color::black());
    painter.draw_hline({ox, oy}, sr.width(), Color::dark_cyan());

    // Header row (5x8 font)
    const Style hdr_style{font::fixed_5x8, Color{12, 24, 32}, Color::cyan()};
    painter.fill_rectangle({ox, oy + 1, sr.width(), HEADER_H - 1}, Color{12, 24, 32});
    painter.draw_string({ox + 3, oy + 3}, hdr_style, "SUS  TARGET         CFO    FLAGS");

    // 7 visible threat rows
    for (int r = 0; r < VISIBLE_ROWS; r++) {
        const int rank = scroll_top_ + r;
        const int16_t ry = static_cast<int16_t>(oy + HEADER_H + r * ROW_H);

        if (rank >= count_) continue;
        const int idx = order_[rank];
        if (idx < 0 || idx >= static_cast<int>(MAX_DEVICES)) continue;
        const auto& d = devices_[idx];
        if (!d.active) continue;

        const bool is_sel = (rank == selected_rank_);
        const Color bg = is_sel ? Color{28, 36, 48} : Color::black();
        const Color fg = score_color(d.sus_score);

        if (is_sel) {
            painter.fill_rectangle({ox, ry, sr.width(), ROW_H}, bg);
            painter.draw_rectangle({ox, ry, sr.width(), ROW_H}, has_focus() ? Color::yellow() : Color::dark_grey());
        }

        // Format fixed-column row in 5x8 font (up to 46 chars across 240 px)
        char row_buf[48]{};
        char ppm_buf[12]{};
        char flg_buf[8]{};
        char name_buf[14]{};

        format_signed_tenth(ppm_buf, sizeof(ppm_buf), d.cfo_cppm);
        format_flags_compact(d.flags, flg_buf);

        if (d.has_label) {
            strncpy(name_buf, d.label, 12);
            name_buf[12] = '\0';
        } else {
            format_short_mac(d.mac, name_buf);
        }

        // Score 3 chars right-aligned
        const int s = d.sus_score;
        row_buf[0] = (s >= 100) ? '1' : ' ';
        row_buf[1] = (s >= 10) ? static_cast<char>('0' + (s / 10) % 10) : ' ';
        row_buf[2] = static_cast<char>('0' + (s % 10));
        row_buf[3] = '%';
        row_buf[4] = ' ';

        int p = 5;
        int nlen = static_cast<int>(strlen(name_buf));
        for (int i = 0; i < 13; i++) {
            row_buf[p++] = (i < nlen) ? name_buf[i] : ' ';
        }
        row_buf[p++] = ' ';

        int plen = static_cast<int>(strlen(ppm_buf));
        for (int i = 0; i < plen && i < 6; i++) {
            row_buf[p++] = ppm_buf[i];
        }
        row_buf[p++] = 'p';
        for (int i = plen; i < 6; i++) {
            row_buf[p++] = ' ';
        }
        row_buf[p++] = ' ';

        int flen = static_cast<int>(strlen(flg_buf));
        for (int i = 0; i < 7 && i < flen; i++) {
            row_buf[p++] = flg_buf[i];
        }
        row_buf[p] = '\0';

        const Style row_style{font::fixed_5x8, bg, fg};
        painter.draw_string({ox + 3, ry + 4}, row_style, row_buf);
    }

    // Divider above sparkline
    const int16_t sy_top = static_cast<int16_t>(oy + SPARK_Y);
    const int16_t spark_h = static_cast<int16_t>(sr.height() - SPARK_Y - 2);
    const int16_t sy_mid = static_cast<int16_t>(sy_top + spark_h / 2);

    painter.draw_hline({ox, sy_top - 2}, sr.width(), Color::dark_cyan());
    painter.draw_hline({ox, oy + sr.height() - 1}, sr.width(), Color::dark_cyan());

    // Sparkline grid: mean baseline + +/-15 ppm bounds
    const Style scale_style{font::fixed_5x8, Color::black(), Color::dark_grey()};
    for (int16_t x = ox + 30; x < ox + sr.width() - 4; x += 6) {
        display.draw_pixel({x, sy_mid}, Color::dark_grey());
    }
    painter.draw_string({ox + 2, sy_top + 1}, scale_style, "+15p");
    painter.draw_string({ox + 2, sy_mid - 4}, scale_style, "AVG ");
    painter.draw_string({ox + 2, sy_top + spark_h - 9}, scale_style, "-15p");

    // Draw live CFO history sparkline for currently selected device
    if (selected_rank_ >= 0 && selected_rank_ < count_) {
        const int idx = order_[selected_rank_];
        if (idx >= 0 && idx < static_cast<int>(MAX_DEVICES) && devices_[idx].active) {
            const auto& d = devices_[idx];
            const int32_t mean_dppm = d.cfo_cppm / 10;
            const int16_t plot_x0 = static_cast<int16_t>(ox + 30);
            const int16_t half_h = static_cast<int16_t>((spark_h - 6) / 2);

            if (d.hist_count == 0) {
                painter.draw_string({ox + 60, sy_mid - 4}, scale_style, "Waiting for packets...");
            } else {
                const int start = (d.hist_count < HIST_LEN) ? 0 : d.hist_head;
                int16_t prev_px = 0, prev_py = 0;

                for (int k = 0; k < d.hist_count; k++) {
                    const int slot = (start + k) & (HIST_LEN - 1);
                    int32_t diff_dppm = static_cast<int32_t>(d.hist_dppm[slot]) - mean_dppm;
                    const int32_t abs_diff = (diff_dppm < 0) ? -diff_dppm : diff_dppm;
                    if (diff_dppm > 150) diff_dppm = 150;
                    if (diff_dppm < -150) diff_dppm = -150;

                    const int16_t px = static_cast<int16_t>(plot_x0 + k * 6);
                    const int16_t py = static_cast<int16_t>(sy_mid - (diff_dppm * half_h) / 150);

                    Color pt_col = Color::green();
                    if (abs_diff >= 35) {
                        pt_col = Color::red();
                    } else if (abs_diff >= 18) {
                        pt_col = Color::orange();
                    }

                    if (k > 0) {
                        display.draw_line({prev_px, prev_py}, {px, py}, pt_col);
                    }
                    painter.fill_rectangle({px - 1, py - 1, 3, 3}, pt_col);
                    prev_px = px;
                    prev_py = py;
                }
            }
        }
    } else {
        painter.draw_string({ox + 56, sy_mid - 4}, scale_style, "Scanning BLE 37/38/39...");
    }
}

bool QuartzGuardWidget::on_encoder(const EncoderEvent delta) {
    if (owner_ && delta != 0) {
        owner_->step_selection((delta > 0) ? 1 : -1);
        return true;
    }
    return false;
}

bool QuartzGuardWidget::on_key(const KeyEvent key) {
    if (key == KeyEvent::Down || key == KeyEvent::Right) {
        if (owner_) owner_->step_selection(1);
        return true;
    }
    if (key == KeyEvent::Up || key == KeyEvent::Left) {
        if (owner_) owner_->step_selection(-1);
        return true;
    }
    return false;
}

bool QuartzGuardWidget::on_touch(const TouchEvent event) {
    if (event.type == TouchEvent::Type::Start) {
        focus();
        const Rect sr = screen_rect();
        const int16_t ty = static_cast<int16_t>(event.point.y() - sr.top());
        if (ty >= HEADER_H && ty < TABLE_H) {
            const int row = (ty - HEADER_H) / ROW_H;
            const int rank = scroll_top_ + row;
            if (rank >= 0 && rank < count_ && owner_) {
                owner_->select_rank(rank);
            }
        }
        return true;
    }
    return false;
}

// ============================================================================
// QuartzGuardView
// ============================================================================

QuartzGuardView::QuartzGuardView(NavigationView& nav)
    : nav_{nav} {
    baseband::run_prepared_image(portapack::memory::map::m4_code.base());

    add_children({
        &options_channel,
        &field_rf_amp,
        &field_lna,
        &field_vga,
        &options_sens,
        &rssi,
        &channel,
        &button_filter,
        &button_prev,
        &button_next,
        &button_clear,
        &text_status,
        &guard_widget,
        &text_l1,
        &text_l2,
        &text_l3,
        &text_l4,
    });

    options_channel.on_change = [this](size_t, int32_t v) {
        if (v == 40) {
            auto_channel_ = true;
            tune_channel(37);
        } else {
            auto_channel_ = false;
            tune_channel(static_cast<uint8_t>(v));
        }
    };

    options_sens.on_change = [this](size_t, int32_t v) {
        sens_level_ = static_cast<uint8_t>(v);
        evaluate_all_scores();
        rebuild_order();
        update_inspector();
    };

    button_filter.on_select = [this](Button&) {
        toggle_filter();
    };

    button_prev.on_select = [this](Button&) {
        step_selection(-1);
    };

    button_next.on_select = [this](Button&) {
        step_selection(1);
    };

    button_clear.on_select = [this](Button&) {
        clear_devices();
    };

    options_channel.set_selected_index(0, false);
    options_sens.set_selected_index(0, false);

    receiver_model.set_lna(32);
    receiver_model.set_vga(32);

    tune_channel(37);
    receiver_model.enable();
}

QuartzGuardView::~QuartzGuardView() {
    receiver_model.disable();
    baseband::shutdown();
}

void QuartzGuardView::focus() {
    guard_widget.focus();
}

void QuartzGuardView::tune_channel(uint8_t ch) {
    channel_number_ = ch;
    receiver_model.set_target_frequency(channel_to_freq_hz(ch));
    send_btlerx_channel(ch);
}

void QuartzGuardView::parse_ble_label(const uint8_t* data, uint8_t len, char* out, size_t out_size, bool& found) const {
    if (out_size < 2) return;
    uint8_t pos = 0;
    const char* hint = nullptr;

    while (pos < len) {
        const uint8_t ad_len = data[pos++];
        if (ad_len == 0 || pos + ad_len > len) break;
        const uint8_t ad_type = data[pos];
        const uint8_t plen = static_cast<uint8_t>(ad_len - 1);
        const uint8_t* payload = &data[pos + 1];

        if ((ad_type == 0x08 || ad_type == 0x09) && plen > 0) {
            size_t n = 0;
            for (uint8_t i = 0; i < plen && n + 1 < out_size; i++) {
                if (payload[i] >= 32 && payload[i] <= 126) {
                    out[n++] = static_cast<char>(payload[i]);
                }
            }
            if (n > 0) {
                out[n] = '\0';
                found = true;
                return;
            }
        }
        if (ad_type == 0xFF && plen >= 2 && !hint) {
            const uint16_t cid = static_cast<uint16_t>(payload[0] | (payload[1] << 8));
            if (cid == 0x004C) {
                if (plen >= 4 && payload[2] == 0x12 && payload[3] == 0x19) hint = "AirTag";
                else if (plen >= 4 && payload[2] == 0x02 && payload[3] == 0x15) hint = "iBeacon";
                else if (plen >= 3 && payload[2] == 0x07) hint = "AirPods";
                else hint = "Apple BLE";
            } else if (cid == 0x0075) hint = "Samsung";
            else if (cid == 0x0006) hint = "Microsoft";
            else if (cid == 0x00E0) hint = "Google";
            else if (cid == 0x038F) hint = "Xiaomi";
            else if (cid == 0x0059) hint = "Nordic";
        }
        if (ad_type == 0x16 && plen >= 2 && !hint) {
            const uint16_t uuid16 = static_cast<uint16_t>(payload[0] | (payload[1] << 8));
            if (uuid16 == 0xFD59 || uuid16 == 0xFD5A) hint = "SmartTag";
            else if (uuid16 == 0xFD84 || uuid16 == 0xFEED) hint = "Tile";
            else if (uuid16 == 0xFE2C) hint = "FastPair";
        }
        pos = static_cast<uint8_t>(pos + ad_len);
    }

    if (hint && !found) {
        strncpy(out, hint, out_size - 1);
        out[out_size - 1] = '\0';
        found = true;
    }
}

void QuartzGuardView::on_ble_packet(const BlePacketData* packet) {
    if (!packet) return;

    // Validate PQGD forensic trailer in data[30..39]
    if (packet->data[30] != GUARD_MAGIC_0 || packet->data[31] != GUARD_MAGIC_1) {
        return;
    }

    const uint32_t cfo_u32 = static_cast<uint32_t>(packet->data[32]) |
                             (static_cast<uint32_t>(packet->data[33]) << 8) |
                             (static_cast<uint32_t>(packet->data[34]) << 16) |
                             (static_cast<uint32_t>(packet->data[35]) << 24);
    const int32_t cfo_hz = static_cast<int32_t>(cfo_u32);
    const uint16_t chp_u16 = static_cast<uint16_t>(packet->data[36]) |
                             (static_cast<uint16_t>(packet->data[37]) << 8);
    const int16_t chirp_10hz = static_cast<int16_t>(chp_u16);
    const int16_t dev_khz = static_cast<int16_t>(packet->data[38]) * 2;
    const uint8_t ch_idx = (packet->data[39] >> 6) & 0x03u;
    const uint8_t am_pct = packet->data[39] & 0x3Fu;

    const int32_t freq_mhz = ch_idx_to_mhz(ch_idx);
    const int32_t cppm = (cfo_hz * 100) / freq_mhz;
    if (cppm > 9000 || cppm < -9000) return;

    const int32_t rx_gain = static_cast<int32_t>(receiver_model.lna()) +
                            static_cast<int32_t>(receiver_model.vga()) +
                            (receiver_model.rf_amp() ? 14 : 0);
    const int16_t dbm = static_cast<int16_t>(packet->max_dB - rx_gain);

    const uint32_t phash = (packet->dataLen >= 10) ? fnv1a_hash(packet->data, packet->dataLen) : 0u;

    // 1. Match by exact MAC first
    int idx = -1;
    for (size_t i = 0; i < MAX_DEVICES; i++) {
        if (devices_[i].active && mac_equal(devices_[i].mac, packet->macAddress)) {
            idx = static_cast<int>(i);
            break;
        }
    }

    // 2. If MAC rotated simultaneously with CFO hop, match exact identical long payload + close RSSI
    if (idx < 0 && phash != 0u) {
        for (size_t i = 0; i < MAX_DEVICES; i++) {
            const auto& d = devices_[i];
            if (!d.active) continue;
            if (d.payload_hash == phash && d.payload_len == packet->dataLen) {
                int16_t rdiff = dbm - d.rssi_dbm;
                if (rdiff < 0) rdiff = -rdiff;
                if (rdiff <= 10 && (tick_count_ - d.last_seen_tick) < 300) {
                    idx = static_cast<int>(i);
                    break;
                }
            }
        }
    }

    // 3. Allocate free slot or evict lowest-suspicion oldest slot
    if (idx < 0) {
        uint32_t oldest_tick = 0xFFFFFFFFu;
        int oldest_idx = 0;
        for (size_t i = 0; i < MAX_DEVICES; i++) {
            if (!devices_[i].active) {
                idx = static_cast<int>(i);
                break;
            }
            // Prefer evicting clean old devices before suspicious ones
            const uint32_t weight = devices_[i].last_seen_tick + static_cast<uint32_t>(devices_[i].sus_score) * 30u;
            if (weight < oldest_tick) {
                oldest_tick = weight;
                oldest_idx = static_cast<int>(i);
            }
        }
        if (idx < 0) idx = oldest_idx;

        auto& d = devices_[idx];
        d = GuardDevice{};
        d.active = true;
        memcpy(d.mac, packet->macAddress, 6);
        d.payload_hash = phash;
        d.payload_len = packet->dataLen;
        d.cfo_cppm = cppm;
        d.last_cppm = cppm;
        d.last_cfo_hz = cfo_hz;
        d.dev_khz = dev_khz;
        d.chirp_10hz = chirp_10hz;
        d.am_pct = am_pct;
        d.rssi_dbm = dbm;
        if (ch_idx < 3) {
            d.ch_cppm[ch_idx] = cppm;
            d.ch_cnt[ch_idx] = 1;
        }
        d.hist_dppm[0] = static_cast<int16_t>(cppm / 10);
        d.hist_head = 1;
        d.hist_count = 1;
        d.pkt_count = 1;
        d.last_seen_tick = tick_count_;
        d.last_ch_idx = ch_idx;
        parse_ble_label(packet->data, packet->dataLen, d.label, sizeof(d.label), d.has_label);
    } else {
        auto& d = devices_[idx];
        memcpy(d.mac, packet->macAddress, 6);

        // Instantaneous packet-to-packet jump check:
        // Account for HackRF's small (~2-3 ppm) RFFC5072 LO step when comparing across
        // different advertising channels so channel hopping never causes false JMP alerts.
        int32_t step = cppm - d.last_cppm;
        if (step < 0) step = -step;
        const int32_t base_jmp = (sens_level_ == 0) ? 450 : (sens_level_ == 1 ? 300 : 200);
        const int32_t jump_thresh = (ch_idx == d.last_ch_idx) ? base_jmp : (base_jmp + 250);
        if (ch_idx == d.last_ch_idx || step >= jump_thresh) {
            if (step > d.max_jump_cppm) d.max_jump_cppm = step;
        }
        if (step >= jump_thresh) {
            if (d.jump_hits < 255) d.jump_hits++;
        }

        // EMA jitter & CFO update
        int32_t delta = cppm - d.cfo_cppm;
        int32_t abs_delta = (delta < 0) ? -delta : delta;
        if (d.pkt_count < 8) {
            d.cfo_cppm += delta / static_cast<int32_t>(d.pkt_count + 1);
            d.jitter_cppm = (d.jitter_cppm * static_cast<int32_t>(d.pkt_count) + abs_delta) /
                            static_cast<int32_t>(d.pkt_count + 1);
        } else {
            d.cfo_cppm = (d.cfo_cppm * 7 + cppm) / 8;
            d.jitter_cppm = (d.jitter_cppm * 7 + abs_delta) / 8;
        }

        d.last_cppm = cppm;
        d.last_cfo_hz = cfo_hz;
        d.dev_khz = static_cast<int16_t>((d.dev_khz * 3 + dev_khz) / 4);
        d.chirp_10hz = static_cast<int16_t>((d.chirp_10hz * 3 + chirp_10hz) / 4);
        d.am_pct = static_cast<uint8_t>((static_cast<uint16_t>(d.am_pct) * 3u + am_pct) / 4u);
        d.rssi_dbm = static_cast<int16_t>((d.rssi_dbm * 3 + dbm) / 4);

        if (ch_idx < 3) {
            if (d.ch_cnt[ch_idx] == 0) {
                d.ch_cppm[ch_idx] = cppm;
            } else {
                d.ch_cppm[ch_idx] = (d.ch_cppm[ch_idx] * 3 + cppm) / 4;
            }
            if (d.ch_cnt[ch_idx] < 65000) d.ch_cnt[ch_idx]++;
        }

        // Push to circular sparkline buffer
        d.hist_dppm[d.hist_head] = static_cast<int16_t>(cppm / 10);
        d.hist_head = static_cast<uint8_t>((d.hist_head + 1u) & (HIST_LEN - 1u));
        if (d.hist_count < HIST_LEN) d.hist_count++;

        d.pkt_count++;
        d.last_seen_tick = tick_count_;
        d.last_ch_idx = ch_idx;
        parse_ble_label(packet->data, packet->dataLen, d.label, sizeof(d.label), d.has_label);
    }
}

void QuartzGuardView::evaluate_all_scores() {
    // Hardware-calibrated 1 MSPS thresholds (0=Norm, 1=High, 2=Lab)
    // Accounts for HackRF RFFC5072/MAX2837 ~2-3 ppm inter-channel LO step and 4->1 MSPS FIR shaping.
    const int32_t jmp_th  = (sens_level_ == 0) ? 450  : (sens_level_ == 1 ? 300 : 200);  // 4.5 / 3.0 / 2.0 ppm
    const int32_t jit_th  = (sens_level_ == 0) ? 280  : (sens_level_ == 1 ? 200 : 130);  // 2.8 / 2.0 / 1.3 ppm
    const int32_t chx_th  = (sens_level_ == 0) ? 550  : (sens_level_ == 1 ? 400 : 260);  // 5.5 / 4.0 / 2.6 ppm
    const int16_t drf_th  = (sens_level_ == 0) ? 1100 : (sens_level_ == 1 ? 800 : 550);  // 11.0 / 8.0 / 5.5 kHz
    const uint8_t am_th   = (sens_level_ == 0) ? 22   : (sens_level_ == 1 ? 17  : 13);   // 22% / 17% / 13%

    for (size_t i = 0; i < MAX_DEVICES; i++) {
        auto& d = devices_[i];
        if (!d.active) continue;

        uint8_t flg = 0;
        int score = 0;

        // 1. Sudden CFO step / frequency hopping
        if (d.pkt_count >= 2 && (d.max_jump_cppm >= jmp_th || d.jump_hits >= 1)) {
            flg |= FLAG_JMP;
            score += (d.jump_hits >= 3 || d.max_jump_cppm >= jmp_th * 2) ? 45 : 30;
        }

        // 2. Persistent high CFO variance / per-packet randomization
        if (d.pkt_count >= 4 && d.jitter_cppm >= jit_th) {
            flg |= FLAG_JIT;
            score += (d.jitter_cppm >= jit_th * 2) ? 35 : 22;
        }

        // 3. Cross-channel ppm divergence (fixed-Hz shift instead of crystal ppm scaling)
        int32_t max_ch_diff = 0;
        for (int a = 0; a < 3; a++) {
            if (d.ch_cnt[a] < 3) continue;
            for (int b = a + 1; b < 3; b++) {
                if (d.ch_cnt[b] < 3) continue;
                int32_t diff = d.ch_cppm[a] - d.ch_cppm[b];
                if (diff < 0) diff = -diff;
                if (diff > max_ch_diff) max_ch_diff = diff;
            }
        }
        if (max_ch_diff >= chx_th) {
            flg |= FLAG_CHX;
            score += 28;
        }

        // 4. Intra-packet frequency chirp (VCO pull / unstable synthesizer)
        int16_t abs_chp = (d.chirp_10hz < 0) ? -d.chirp_10hz : d.chirp_10hz;
        if (d.pkt_count >= 3 && abs_chp >= drf_th) {
            flg |= FLAG_DRF;
            score += 20;
        }

        // 5. Constant-envelope AM ripple (SDR I/Q imbalance or digital frequency shift tell)
        if (d.pkt_count >= 3 && d.am_pct >= am_th) {
            flg |= FLAG_AM;
            score += 20;
        }

        // 6. Abnormal GFSK modulation deviation (1 MSPS decimated normal range: 136..276 kHz)
        if (d.pkt_count >= 3 && (d.dev_khz < 136 || d.dev_khz > 276)) {
            flg |= FLAG_DEV;
            score += 18;
        }

        // 7. Crystal-clone collision: another active device at almost the exact same CFO
        //    but with a clearly different RF physical signature (deviation or AM ripple).
        if (d.pkt_count >= 3) {
            for (size_t j = 0; j < MAX_DEVICES; j++) {
                if (i == j || !devices_[j].active || devices_[j].pkt_count < 3) continue;
                int32_t cdiff = d.cfo_cppm - devices_[j].cfo_cppm;
                if (cdiff < 0) cdiff = -cdiff;
                if (cdiff <= 120) {
                    int16_t ddiff = d.dev_khz - devices_[j].dev_khz;
                    if (ddiff < 0) ddiff = -ddiff;
                    int16_t adiff = static_cast<int16_t>(d.am_pct) - static_cast<int16_t>(devices_[j].am_pct);
                    if (adiff < 0) adiff = -adiff;
                    if (ddiff >= 28 || adiff >= 14) {
                        flg |= FLAG_CLN;
                        score += 22;
                        break;
                    }
                }
            }
        }

        if (score > 100) score = 100;
        d.flags = flg;
        d.sus_score = static_cast<uint8_t>(score);
    }
}

void QuartzGuardView::rebuild_order() {
    // Remember currently selected device index across re-sorts
    int prev_dev_idx = -1;
    if (selected_rank_ >= 0 && selected_rank_ < sorted_count_) {
        prev_dev_idx = sorted_order_[selected_rank_];
    }

    sorted_count_ = 0;
    for (size_t i = 0; i < MAX_DEVICES; i++) {
        if (!devices_[i].active) continue;
        if (alerts_only_ && devices_[i].sus_score < 25) continue;
        sorted_order_[sorted_count_++] = static_cast<int8_t>(i);
    }

    // Insertion sort: highest suspicion score first, then packet count
    for (int i = 1; i < sorted_count_; i++) {
        const int8_t key = sorted_order_[i];
        int j = i - 1;
        while (j >= 0) {
            const auto& a = devices_[sorted_order_[j]];
            const auto& b = devices_[key];
            const bool swap_needed = (b.sus_score > a.sus_score) ||
                                     (b.sus_score == a.sus_score && b.pkt_count > a.pkt_count);
            if (!swap_needed) break;
            sorted_order_[j + 1] = sorted_order_[j];
            j--;
        }
        sorted_order_[j + 1] = key;
    }

    selected_rank_ = 0;
    if (prev_dev_idx >= 0) {
        for (int r = 0; r < sorted_count_; r++) {
            if (sorted_order_[r] == prev_dev_idx) {
                selected_rank_ = r;
                break;
            }
        }
    }
    if (sorted_count_ == 0) selected_rank_ = -1;

    guard_widget.update_view(sorted_order_, sorted_count_, selected_rank_, tick_count_);
}

void QuartzGuardView::on_frame_sync() {
    tick_count_++;

    // Auto-hop BLE advertising channels 37 -> 38 -> 39 every ~400 ms
    if (auto_channel_) {
        if (++hop_divider_ >= 24) {
            hop_divider_ = 0;
            const uint8_t next_ch = (channel_number_ < 39) ? static_cast<uint8_t>(channel_number_ + 1) : 37;
            tune_channel(next_ch);
        }
    }

    // Re-score & refresh UI at ~4 Hz (every 15 ticks)
    if (++paint_divider_ >= 15) {
        paint_divider_ = 0;

        // Prune inactive devices after 60 s (3600 ticks)
        for (size_t i = 0; i < MAX_DEVICES; i++) {
            if (devices_[i].active && (tick_count_ - devices_[i].last_seen_tick) > 3600) {
                devices_[i].active = false;
            }
        }

        evaluate_all_scores();
        rebuild_order();
        update_inspector();
    }
}

void QuartzGuardView::step_selection(int delta) {
    if (sorted_count_ <= 0) {
        selected_rank_ = -1;
        return;
    }
    selected_rank_ = (selected_rank_ + delta + sorted_count_) % sorted_count_;
    guard_widget.update_view(sorted_order_, sorted_count_, selected_rank_, tick_count_);
    update_inspector();
}

void QuartzGuardView::select_rank(int rank) {
    if (rank >= 0 && rank < sorted_count_) {
        selected_rank_ = rank;
        guard_widget.update_view(sorted_order_, sorted_count_, selected_rank_, tick_count_);
        update_inspector();
    }
}

void QuartzGuardView::clear_devices() {
    for (size_t i = 0; i < MAX_DEVICES; i++) {
        devices_[i] = GuardDevice{};
    }
    sorted_count_ = 0;
    selected_rank_ = -1;
    guard_widget.update_view(sorted_order_, 0, -1, tick_count_);
    update_inspector();
}

void QuartzGuardView::toggle_filter() {
    alerts_only_ = !alerts_only_;
    button_filter.set_text(alerts_only_ ? "Sus!" : "All");
    rebuild_order();
    update_inspector();
}

void QuartzGuardView::update_inspector() {
    int total_ok = 0;
    int total_sus = 0;
    for (size_t i = 0; i < MAX_DEVICES; i++) {
        if (!devices_[i].active) continue;
        if (devices_[i].sus_score >= 25) total_sus++;
        else total_ok++;
    }

    text_status.set(to_string_dec_int(total_sus) + "! / " + to_string_dec_int(total_ok) + " OK");

    if (selected_rank_ < 0 || selected_rank_ >= sorted_count_) {
        text_l1.set(alerts_only_ ? "No suspicious devices yet" : ("Scanning BLE Ch" + to_string_dec_uint(channel_number_) + "..."));
        text_l2.set("Detects: JMP JIT CHX DRF AM");
        text_l3.set("Flat sparkline = real crystal");
        text_l4.set("Spikes/flags = CFO spoof/SDR");
        return;
    }

    const auto& d = devices_[sorted_order_[selected_rank_]];

    // Line 1: Label/MAC + Score + Flag names
    std::string l1;
    if (d.has_label) {
        l1 = d.label;
    } else {
        char mbuf[13]{};
        format_short_mac(d.mac, mbuf);
        l1 = mbuf;
    }
    l1 += " " + to_string_dec_uint(d.sus_score) + "% ";
    format_flags_words(d.flags, l1);
    text_l1.set(l1);

    // Line 2: CFO, jitter, max jump
    char cbuf[12]{}, jbuf[12]{}, mbuf[12]{};
    format_signed_tenth(cbuf, sizeof(cbuf), d.cfo_cppm);
    format_signed_tenth(jbuf, sizeof(jbuf), d.jitter_cppm);
    format_signed_tenth(mbuf, sizeof(mbuf), d.max_jump_cppm);
    text_l2.set(std::string("Q:") + cbuf + "p J:" + (jbuf + 1) + " Max:" + (mbuf + 1) + "p");

    // Line 3: Modulation deviation, intra-packet chirp, AM ripple
    char chp_buf[12]{};
    format_signed_tenth(chp_buf, sizeof(chp_buf), static_cast<int32_t>(d.chirp_10hz));
    text_l3.set("Dev:" + to_string_dec_int(d.dev_khz) + "k Chp:" + chp_buf + "k AM:" + to_string_dec_uint(d.am_pct) + "%");

    // Line 4: Compact per-channel CFO comparison + RSSI/packets (<= 29 chars, never clips!)
    std::string l4;
    int seen_chs = 0;
    for (int c = 0; c < 3; c++) {
        if (d.ch_cnt[c] > 0) seen_chs++;
    }
    for (int c = 0; c < 3; c++) {
        if (d.ch_cnt[c] == 0) continue;
        if (seen_chs == 3) {
            const int32_t rounded = (d.ch_cppm[c] >= 0) ? ((d.ch_cppm[c] + 50) / 100) : ((d.ch_cppm[c] - 50) / 100);
            l4 += to_string_dec_int(37 + c) + ":" + (rounded >= 0 ? "+" : "") + to_string_dec_int(rounded) + " ";
        } else {
            char b[12]{};
            format_signed_tenth(b, sizeof(b), d.ch_cppm[c]);
            l4 += "C" + to_string_dec_int(37 + c) + ":" + b + " ";
        }
    }
    l4 += to_string_dec_int(d.rssi_dbm) + "dB P" + to_string_dec_uint(d.pkt_count);
    text_l4.set(l4);
}

}  // namespace ui::external_app::quartz_guard
