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

#ifndef __UI_QUARTZ_GUARD_H__
#define __UI_QUARTZ_GUARD_H__

#include "ui.hpp"
#include "ui_navigation.hpp"
#include "ui_receiver.hpp"
#include "radio_state.hpp"
#include "message.hpp"

#include <cstdint>

namespace ui::external_app::quartz_guard {

static constexpr size_t MAX_DEVICES = 20;
static constexpr size_t HIST_LEN = 32;

static constexpr uint8_t GUARD_MAGIC_0 = 0x51;  // 'Q'
static constexpr uint8_t GUARD_MAGIC_1 = 0x47;  // 'G'

// Physical-layer crystal-hiding / spoofing anomaly bitmask
static constexpr uint8_t FLAG_JMP = 1u << 0;  // Sudden CFO step / hopping
static constexpr uint8_t FLAG_JIT = 1u << 1;  // High CFO variance / randomization
static constexpr uint8_t FLAG_CHX = 1u << 2;  // Cross-channel ppm divergence (Ch37/38/39)
static constexpr uint8_t FLAG_DRF = 1u << 3;  // Intra-packet frequency chirp (head vs tail)
static constexpr uint8_t FLAG_AM  = 1u << 4;  // Constant-envelope AM ripple (SDR I/Q tell)
static constexpr uint8_t FLAG_DEV = 1u << 5;  // Abnormal GFSK modulation deviation
static constexpr uint8_t FLAG_CLN = 1u << 6;  // Crystal-clone collision (same CFO, diff RF sig)

struct GuardDevice {
    bool active{false};
    uint8_t mac[6]{};
    uint32_t payload_hash{0};
    uint8_t payload_len{0};
    char label[14]{};
    bool has_label{false};

    int32_t cfo_cppm{0};       // EMA-smoothed CFO (0.01 ppm)
    int32_t last_cppm{0};      // Most recent packet CFO (0.01 ppm)
    int32_t jitter_cppm{0};    // EMA-smoothed |delta| (0.01 ppm)
    int32_t max_jump_cppm{0};  // Largest packet-to-packet jump observed (0.01 ppm)
    int32_t last_cfo_hz{0};

    // Per-advertising-channel CFO averages (index 0=Ch37, 1=Ch38, 2=Ch39)
    int32_t ch_cppm[3]{0, 0, 0};
    uint16_t ch_cnt[3]{0, 0, 0};

    // Physical-layer RF fingerprint metrics (EMA-smoothed)
    int16_t dev_khz{250};      // GFSK deviation in kHz
    int16_t chirp_10hz{0};     // Intra-packet drift in 10 Hz units
    uint8_t am_pct{0};         // Constant-envelope AM ripple %
    int16_t rssi_dbm{-90};

    // Circular history of last 32 packet CFOs in 0.1 ppm units (for sparkline)
    int16_t hist_dppm[HIST_LEN]{};
    uint8_t hist_head{0};
    uint8_t hist_count{0};

    uint32_t pkt_count{0};
    uint32_t last_seen_tick{0};
    uint8_t last_ch_idx{0};

    uint8_t sus_score{0};      // 0..100 weighted suspicion score
    uint8_t flags{0};          // Bitmask of FLAG_* anomalies
    uint8_t jump_hits{0};      // Count of sudden jump events
};

class QuartzGuardView;

class QuartzGuardWidget : public Widget {
   public:
    QuartzGuardWidget(Rect parent_rect, GuardDevice* devices, QuartzGuardView* owner);

    QuartzGuardWidget(const QuartzGuardWidget&) = delete;
    QuartzGuardWidget& operator=(const QuartzGuardWidget&) = delete;

    void paint(Painter& painter) override;
    bool on_encoder(const EncoderEvent delta) override;
    bool on_key(const KeyEvent key) override;
    bool on_touch(const TouchEvent event) override;

    void update_view(const int8_t* order, int count, int selected_rank, uint32_t now_tick);

   private:
    static constexpr int VISIBLE_ROWS = 7;
    static constexpr int HEADER_H = 12;
    static constexpr int ROW_H = 15;
    static constexpr int TABLE_H = HEADER_H + VISIBLE_ROWS * ROW_H;  // 117 px
    static constexpr int SPARK_Y = TABLE_H + 3;                      // 120 px

    GuardDevice* devices_{nullptr};
    QuartzGuardView* owner_{nullptr};
    int8_t order_[MAX_DEVICES]{};
    int count_{0};
    int selected_rank_{0};
    int scroll_top_{0};
    uint32_t now_tick_{0};
};

class QuartzGuardView : public View {
   public:
    QuartzGuardView(NavigationView& nav);
    ~QuartzGuardView();

    void focus() override;
    std::string title() const override { return "Quartz Guard"; };

    void step_selection(int delta);
    void select_rank(int rank);

   private:
    NavigationView& nav_;

    RxRadioState radio_state_{
        2402000000 /* frequency */,
        4000000 /* bandwidth */,
        4000000 /* sampling rate */,
        ReceiverModel::Mode::WidebandFMAudio};

    GuardDevice devices_[MAX_DEVICES]{};
    int8_t sorted_order_[MAX_DEVICES]{};
    int sorted_count_{0};
    int selected_rank_{0};

    uint8_t channel_number_{37};
    bool auto_channel_{true};
    bool alerts_only_{false};
    uint8_t sens_level_{0};  // 0=Norm, 1=High, 2=Lab
    uint32_t tick_count_{0};
    uint8_t hop_divider_{0};
    uint8_t paint_divider_{0};

    // Row 0 (y = 0..15)
    OptionsField options_channel{
        {0, 0},
        5,
        {{"Auto ", 40},
         {"Ch.37", 37},
         {"Ch.38", 38},
         {"Ch.39", 39}}};

    RFAmpField field_rf_amp{
        {42, 0}};

    LNAGainField field_lna{
        {60, 0}};

    VGAGainField field_vga{
        {86, 0}};

    OptionsField options_sens{
        {114, 0},
        4,
        {{"Norm", 0},
         {"High", 1},
         {"Lab ", 2}}};

    RSSI rssi{
        {154, 2, 84, 4}};

    Channel channel{
        {154, 8, 84, 4}};

    // Row 1 (y = 18..33)
    Button button_filter{
        {2, 18, 46, 16},
        "All"};

    Button button_prev{
        {52, 18, 24, 16},
        "<"};

    Button button_next{
        {80, 18, 24, 16},
        ">"};

    Button button_clear{
        {108, 18, 42, 16},
        "Clr"};

    Text text_status{
        {154, 18, 84, 16},
        "0! / 0 OK"};

    // Center (y = 36..221, height 186): Sorted Threat Table + Live CFO Sparkline
    QuartzGuardWidget guard_widget{
        {0, 36, 240, 186},
        devices_,
        this};

    // Bottom Forensic Panel (y = 224..303, 4 crisp telemetry lines)
    Text text_l1{
        {4, 226, 232, 16},
        "Monitoring BLE crystals..."};

    Text text_l2{
        {4, 244, 232, 16},
        "Detects: JMP JIT CHX DRF AM"};

    Text text_l3{
        {4, 262, 232, 16},
        "Flat sparkline = real crystal"};

    Text text_l4{
        {4, 280, 232, 16},
        "Spikes/flags = CFO spoof/SDR"};

    MessageHandlerRegistration message_handler_packet{
        Message::ID::BlePacket,
        [this](Message* const p) {
            const auto message = static_cast<const BLEPacketMessage*>(p);
            this->on_ble_packet(message->packet);
        }};

    MessageHandlerRegistration message_handler_frame_sync{
        Message::ID::DisplayFrameSync,
        [this](const Message* const) {
            this->on_frame_sync();
        }};

    void tune_channel(uint8_t ch);
    void on_ble_packet(const BlePacketData* packet);
    void on_frame_sync();
    void clear_devices();
    void toggle_filter();
    void evaluate_all_scores();
    void rebuild_order();
    void update_inspector();
    void parse_ble_label(const uint8_t* data, uint8_t len, char* out, size_t out_size, bool& found) const;
};

}  // namespace ui::external_app::quartz_guard

#endif /*__UI_QUARTZ_GUARD_H__*/
