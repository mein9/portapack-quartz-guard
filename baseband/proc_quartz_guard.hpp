/*
 * Copyright (C) 2026 mein9
 * Based on PortaPack Mayhem BTLERxProcessor (GPLv2+)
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

#ifndef __PROC_QUARTZ_GUARD_H__
#define __PROC_QUARTZ_GUARD_H__

#include "baseband_processor.hpp"
#include "baseband_thread.hpp"
#include "rssi_thread.hpp"

#include "dsp_decimate.hpp"
#include "message.hpp"

#include <array>
#include <cstdint>

class QuartzGuardProcessor : public BasebandProcessor {
   public:
    void execute(const buffer_c8_t& buffer) override;
    void on_message(const Message* const message) override;

   private:
    static constexpr size_t baseband_fs = 4000000;
    static constexpr uint32_t DEFAULT_ACCESS_ADDR = 0x8E89BED6u;
    static constexpr int NUM_PDU_HEADER_BYTE = 2;
    static constexpr int AA_BITS = 32;
    static constexpr int MAX_AMP_SAMPLES = 360;

    // Forensic trailer packed into BlePacketData::data[30..39]
    static constexpr uint8_t GUARD_MAGIC_0 = 0x51;  // 'Q'
    static constexpr uint8_t GUARD_MAGIC_1 = 0x47;  // 'G'

    enum ParseState : uint8_t {
        Parse_State_Begin = 0,
        Parse_State_PDU_Header,
        Parse_State_PDU_Payload
    };

    enum ADV_PDU_TYPE : uint8_t {
        ADV_IND = 0,
        ADV_DIRECT_IND = 1,
        ADV_NONCONN_IND = 2,
        SCAN_REQ = 3,
        SCAN_RSP = 4,
        CONNECT_REQ = 5,
        ADV_SCAN_IND = 6,
        RESERVED0 = 7
    };

    float get_phase_diff(const complex16_t& sample0, const complex16_t& sample1) const;
    uint32_t crc_init_reorder(uint32_t crc_init) const;
    uint_fast32_t crc24_byte(const uint8_t* byte_in, int num_byte, uint32_t init_hex) const;
    bool crc_check(const uint8_t* tmp_byte, int body_len, uint32_t crc_init) const;
    void dewhiten(uint8_t* buf, int start_byte, int num_bytes) const;
    int verify_payload_byte(int num_payload_byte, ADV_PDU_TYPE type) const;

    void resetToDefaultState();
    void demodulateFSKBits(const buffer_c8_t& raw_buffer, int num_demod_byte);
    void handleBeginState();
    void handlePDUHeaderState(const buffer_c8_t& raw_buffer);
    void handlePDUPayloadState(const buffer_c8_t& raw_buffer);
    void configure(const BTLERxConfigureMessage& message);

    std::array<complex16_t, 512> dst{};
    const buffer_c16_t dst_buffer{
        dst.data(),
        dst.size()};

    dsp::decimate::FIRC8xR16x24FS4Decim4 decim_0{};

    uint8_t rb_buf[64]{};
    BlePacketData blePacketData{};

    uint32_t crc_init_internal{0};
    uint32_t access_addr_shift{0};
    complex16_t prev_sample{0, 0};

    // Access address phase history ring buffer (32 symbols)
    float aa_phase[AA_BITS]{};
    uint8_t aa_idx{0};

    // Balanced CFO & FSK deviation accumulators:
    // AA kept separate from body halves [0]/[1] so intra-packet chirp compares
    // strictly symmetric whitened PDU halves (zero Access-Address ISI bias).
    float aa_sum_pos{0.0f};
    float aa_sum_neg{0.0f};
    uint16_t aa_cnt_pos{0};
    uint16_t aa_cnt_neg{0};
    float cfo_sum_pos[2]{0.0f, 0.0f};
    float cfo_sum_neg[2]{0.0f, 0.0f};
    uint16_t cfo_cnt_pos[2]{0, 0};
    uint16_t cfo_cnt_neg[2]{0, 0};
    float cfo_thresh{0.0f};
    uint16_t total_body_bits{0};
    uint16_t body_bit_pos{0};

    // Per-packet envelope amplitude buffer for constant-envelope AM ripple measurement
    uint16_t pkt_amps[MAX_AMP_SAMPLES]{};
    uint16_t pkt_amp_cnt{0};
    uint32_t pkt_amp_sum{0};

    // Per-packet raw RF power accumulator
    uint32_t pkt_pwr_sum{0};
    uint16_t pkt_pwr_cnt{0};

    uint8_t channel_number{37};
    bool configured{false};
    ParseState parseState{Parse_State_Begin};
    int samples_eaten{0};
    uint8_t payload_len{0};
    uint8_t pdu_type{0};
    uint16_t packet_index{0};
    uint8_t bit_index{0};

    /* NB: Threads must remain last members in the class definition. */
    BasebandThread baseband_thread{baseband_fs, this, baseband::Direction::Receive};
    RSSIThread rssi_thread{};

    // Whitening sequences for BLE advertising channels 37, 38, 39
    static constexpr uint8_t scramble_adv[3][42] = {
        {141, 210, 87, 161, 61, 167, 102, 176, 117, 49, 17, 72, 150, 119, 248, 227, 70, 233, 171, 208, 158, 83, 51, 216, 186, 152, 8, 36, 203, 59, 252, 113, 163, 244, 85, 104, 207, 169, 25, 108, 93, 76},
        {214, 197, 68, 32, 89, 222, 225, 143, 27, 165, 175, 66, 123, 78, 205, 96, 235, 98, 34, 144, 44, 239, 240, 199, 141, 210, 87, 161, 61, 167, 102, 176, 117, 49, 17, 72, 150, 119, 248, 227, 70, 233},
        {31, 55, 74, 95, 133, 246, 156, 154, 193, 214, 197, 68, 32, 89, 222, 225, 143, 27, 165, 175, 66, 123, 78, 205, 96, 235, 98, 34, 144, 44, 239, 240, 199, 141, 210, 87, 161, 61, 167, 102, 176, 117},
    };
};

#endif /*__PROC_QUARTZ_GUARD_H__*/
