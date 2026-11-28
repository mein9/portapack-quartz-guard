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

#include "proc_quartz_guard.hpp"
#include "portapack_shared_memory.hpp"
#include "event_m4.hpp"
#include "utility.hpp"

#include <algorithm>
#include <cmath>
#include <cstring>

inline float QuartzGuardProcessor::get_phase_diff(const complex16_t& sample0, const complex16_t& sample1) const {
    const float i0 = static_cast<float>(sample0.real());
    const float q0 = static_cast<float>(sample0.imag());
    const float i1 = static_cast<float>(sample1.real());
    const float q1 = static_cast<float>(sample1.imag());
    const float dI = i1 * i0 + q1 * q0;
    const float dQ = q1 * i0 - i1 * q0;
    return atan2f(dQ, dI);
}

inline uint32_t QuartzGuardProcessor::crc_init_reorder(uint32_t crc_init) const {
    uint32_t crc_init_input = ((crc_init & 0xFFu) << 16) |
                              ((crc_init & 0xFF00u)) |
                              ((crc_init >> 16) & 0xFFu);
    uint32_t crc_init_tmp = 0;
    for (int i = 0; i < 24; i++) {
        crc_init_tmp = (crc_init_tmp << 1) | (crc_init_input & 0x01u);
        crc_init_input >>= 1;
    }
    return crc_init_tmp;
}

uint_fast32_t QuartzGuardProcessor::crc24_byte(const uint8_t* byte_in, int num_byte, uint32_t init_hex) const {
    uint_fast32_t crc = init_hex & 0xFFFFFFu;
    for (int b = 0; b < num_byte; b++) {
        crc ^= byte_in[b];
        for (int bit = 0; bit < 8; bit++) {
            if (crc & 1u) {
                crc = (crc >> 1) ^ 0xDA6000u;
            } else {
                crc >>= 1;
            }
        }
    }
    return crc & 0xFFFFFFu;
}

inline bool QuartzGuardProcessor::crc_check(const uint8_t* tmp_byte, int body_len, uint32_t crc_init) const {
    const uint32_t crc24_calc = static_cast<uint32_t>(crc24_byte(tmp_byte, body_len, crc_init));
    const uint32_t crc24_rx = static_cast<uint32_t>(tmp_byte[body_len + 0]) |
                              (static_cast<uint32_t>(tmp_byte[body_len + 1]) << 8) |
                              (static_cast<uint32_t>(tmp_byte[body_len + 2]) << 16);
    return (crc24_calc != crc24_rx);
}

inline void QuartzGuardProcessor::dewhiten(uint8_t* buf, int start_byte, int num_bytes) const {
    if (channel_number >= 37 && channel_number <= 39) {
        const uint8_t* tbl = scramble_adv[channel_number - 37];
        for (int i = 0; i < num_bytes; i++) {
            if (start_byte + i < 42) {
                buf[start_byte + i] ^= tbl[start_byte + i];
            }
        }
    }
}

inline int QuartzGuardProcessor::verify_payload_byte(int num_payload_byte, ADV_PDU_TYPE type) const {
    if (num_payload_byte <= 6) return -1;
    if (type == ADV_IND || type == ADV_NONCONN_IND || type == SCAN_RSP || type == ADV_SCAN_IND) return 0;
    if (type == ADV_DIRECT_IND || type == SCAN_REQ) return (num_payload_byte == 12) ? 0 : -1;
    if (type == CONNECT_REQ) return (num_payload_byte == 34) ? 0 : -1;
    return -1;
}

inline void QuartzGuardProcessor::resetToDefaultState() {
    parseState = Parse_State_Begin;
    memset(rb_buf, 0, sizeof(rb_buf));
    packet_index = 0;
    bit_index = 0;
    aa_sum_pos = aa_sum_neg = 0.0f;
    aa_cnt_pos = aa_cnt_neg = 0;
    cfo_sum_pos[0] = cfo_sum_pos[1] = 0.0f;
    cfo_sum_neg[0] = cfo_sum_neg[1] = 0.0f;
    cfo_cnt_pos[0] = cfo_cnt_pos[1] = 0;
    cfo_cnt_neg[0] = cfo_cnt_neg[1] = 0;
    cfo_thresh = 0.0f;
    total_body_bits = 0;
    body_bit_pos = 0;
    pkt_amp_cnt = 0;
    pkt_amp_sum = 0;
    pkt_pwr_sum = 0;
    pkt_pwr_cnt = 0;
}

inline void QuartzGuardProcessor::demodulateFSKBits(const buffer_c8_t& raw_buffer, int num_demod_byte) {
    for (; packet_index < num_demod_byte; packet_index++) {
        for (; bit_index < 8; bit_index++) {
            if (samples_eaten >= static_cast<int>(dst_buffer.count)) {
                return;
            }

            const complex16_t curr = dst_buffer.p[samples_eaten];
            const float phaseDiff = get_phase_diff(prev_sample, curr);
            prev_sample = curr;

            const bool bitDecision = (phaseDiff > cfo_thresh);
            if (bitDecision) {
                rb_buf[packet_index] |= static_cast<uint8_t>(1u << bit_index);
            }

            // Split packet body into first half (idx 0) and second half (idx 1)
            // to measure intra-packet frequency chirp (head vs tail CFO).
            const int half = (total_body_bits > 0 && body_bit_pos >= (total_body_bits >> 1)) ? 1 : 0;
            if (phaseDiff > -2.95f && phaseDiff < 2.95f) {
                if (bitDecision) {
                    cfo_sum_pos[half] += phaseDiff;
                    cfo_cnt_pos[half]++;
                } else {
                    cfo_sum_neg[half] += phaseDiff;
                    cfo_cnt_neg[half]++;
                }
            }
            body_bit_pos++;

            // Measure instantaneous decimated envelope magnitude for AM ripple detection.
            // Real BLE GFSK is constant-envelope; SDRs with I/Q imbalance or digital
            // frequency shifting exhibit elevated AM ripple across the packet body.
            const float re_d = static_cast<float>(curr.real());
            const float im_d = static_cast<float>(curr.imag());
            const uint16_t amp = static_cast<uint16_t>(sqrtf(re_d * re_d + im_d * im_d));
            if (pkt_amp_cnt < MAX_AMP_SAMPLES) {
                pkt_amps[pkt_amp_cnt++] = amp;
                pkt_amp_sum += amp;
            }

            // Per-packet raw RF power at 4 MSPS
            const size_t raw_idx = static_cast<size_t>(samples_eaten) * 4u;
            if (raw_idx < raw_buffer.count) {
                const int32_t re = raw_buffer.p[raw_idx].real();
                const int32_t im = raw_buffer.p[raw_idx].imag();
                pkt_pwr_sum += static_cast<uint32_t>(re * re + im * im);
                pkt_pwr_cnt++;
            }

            samples_eaten++;
        }
        bit_index = 0;
    }
}

inline void QuartzGuardProcessor::handleBeginState() {
    while (samples_eaten < static_cast<int>(dst_buffer.count)) {
        const complex16_t curr = dst_buffer.p[samples_eaten];
        const float phaseDiff = get_phase_diff(prev_sample, curr);
        prev_sample = curr;
        samples_eaten++;

        aa_phase[aa_idx] = phaseDiff;
        aa_idx = static_cast<uint8_t>((aa_idx + 1u) & (AA_BITS - 1u));

        const uint32_t bitDecision = (phaseDiff > 0.0f) ? 1u : 0u;
        access_addr_shift = (access_addr_shift >> 1) | (bitDecision << 31);

        if (access_addr_shift == DEFAULT_ACCESS_ADDR) {
            aa_sum_pos = aa_sum_neg = 0.0f;
            aa_cnt_pos = aa_cnt_neg = 0;
            cfo_sum_pos[0] = cfo_sum_pos[1] = 0.0f;
            cfo_sum_neg[0] = cfo_sum_neg[1] = 0.0f;
            cfo_cnt_pos[0] = cfo_cnt_pos[1] = 0;
            cfo_cnt_neg[0] = cfo_cnt_neg[1] = 0;

            for (int k = 0; k < AA_BITS; k++) {
                const float ph = aa_phase[(aa_idx + k) & (AA_BITS - 1u)];
                if (ph > -2.95f && ph < 2.95f) {
                    if ((DEFAULT_ACCESS_ADDR >> k) & 1u) {
                        aa_sum_pos += ph;
                        aa_cnt_pos++;
                    } else {
                        aa_sum_neg += ph;
                        aa_cnt_neg++;
                    }
                }
            }

            if (aa_cnt_pos > 0 && aa_cnt_neg > 0) {
                cfo_thresh = 0.5f * ((aa_sum_pos / static_cast<float>(aa_cnt_pos)) +
                                     (aa_sum_neg / static_cast<float>(aa_cnt_neg)));
            } else {
                cfo_thresh = 0.0f;
            }

            memset(rb_buf, 0, sizeof(rb_buf));
            packet_index = 0;
            bit_index = 0;
            total_body_bits = 0;
            body_bit_pos = 0;
            pkt_amp_cnt = 0;
            pkt_amp_sum = 0;
            pkt_pwr_sum = 0;
            pkt_pwr_cnt = 0;
            parseState = Parse_State_PDU_Header;
            return;
        }
    }
}

inline void QuartzGuardProcessor::handlePDUHeaderState(const buffer_c8_t& raw_buffer) {
    demodulateFSKBits(raw_buffer, NUM_PDU_HEADER_BYTE);
    if (packet_index < NUM_PDU_HEADER_BYTE) return;

    dewhiten(rb_buf, 0, NUM_PDU_HEADER_BYTE);
    pdu_type = rb_buf[0] & 0x0Fu;
    payload_len = rb_buf[1] & 0x3Fu;

    if (payload_len < 6 || payload_len > 37) {
        resetToDefaultState();
        return;
    }

    // Total demodulated body bits (header + payload + 3-byte CRC)
    total_body_bits = static_cast<uint16_t>((NUM_PDU_HEADER_BYTE + payload_len + 3) * 8);
    parseState = Parse_State_PDU_Payload;
}

inline void QuartzGuardProcessor::handlePDUPayloadState(const buffer_c8_t& raw_buffer) {
    const int num_demod_byte = static_cast<int>(payload_len) + 3;
    const int total_bytes = num_demod_byte + NUM_PDU_HEADER_BYTE;

    demodulateFSKBits(raw_buffer, total_bytes);
    if (packet_index < total_bytes) return;

    dewhiten(rb_buf, NUM_PDU_HEADER_BYTE, num_demod_byte);
    const bool crc_error = crc_check(rb_buf, static_cast<int>(payload_len) + 2, crc_init_internal);

    if (pdu_type < RESERVED0 && !crc_error &&
        verify_payload_byte(payload_len, static_cast<ADV_PDU_TYPE>(pdu_type)) == 0) {
        static constexpr float RAD_TO_HZ = 159154.943091895f;  // 1e6 / (2*pi)

        // 1. Full-packet balanced CFO and FSK deviation (AA + both whitened body halves)
        const uint32_t tot_pos = aa_cnt_pos + cfo_cnt_pos[0] + cfo_cnt_pos[1];
        const uint32_t tot_neg = aa_cnt_neg + cfo_cnt_neg[0] + cfo_cnt_neg[1];
        float cfo_rad = 0.0f;
        float dev_rad = 0.0f;
        if (tot_pos > 0 && tot_neg > 0) {
            const float mean_pos = (aa_sum_pos + cfo_sum_pos[0] + cfo_sum_pos[1]) / static_cast<float>(tot_pos);
            const float mean_neg = (aa_sum_neg + cfo_sum_neg[0] + cfo_sum_neg[1]) / static_cast<float>(tot_neg);
            cfo_rad = 0.5f * (mean_pos + mean_neg);
            dev_rad = 0.5f * (mean_pos - mean_neg);
        }
        const int32_t cfo_hz = static_cast<int32_t>(cfo_rad * RAD_TO_HZ);
        const int32_t dev_khz = static_cast<int32_t>((dev_rad * RAD_TO_HZ) * 0.001f);
        const uint8_t dev_2khz = static_cast<uint8_t>(std::max<int32_t>(0, std::min<int32_t>(255, dev_khz / 2)));

        // 2. Intra-packet CFO chirp (second half minus first half, in 10 Hz units)
        int16_t chirp_10hz = 0;
        if (cfo_cnt_pos[0] >= 8 && cfo_cnt_neg[0] >= 8 &&
            cfo_cnt_pos[1] >= 8 && cfo_cnt_neg[1] >= 8) {
            const float cfo0 = 0.5f * ((cfo_sum_pos[0] / static_cast<float>(cfo_cnt_pos[0])) +
                                       (cfo_sum_neg[0] / static_cast<float>(cfo_cnt_neg[0])));
            const float cfo1 = 0.5f * ((cfo_sum_pos[1] / static_cast<float>(cfo_cnt_pos[1])) +
                                       (cfo_sum_neg[1] / static_cast<float>(cfo_cnt_neg[1])));
            const int32_t chirp_val = static_cast<int32_t>(((cfo1 - cfo0) * RAD_TO_HZ) * 0.1f);
            chirp_10hz = static_cast<int16_t>(std::max<int32_t>(-32000, std::min<int32_t>(32000, chirp_val)));
        }

        // 3. Constant-envelope AM ripple (% MAD over interior of packet, trimming 4 edge symbols)
        uint8_t am_ripple_pct = 0;
        if (pkt_amp_cnt > 16 && pkt_amp_sum > 0) {
            const int32_t mean_amp = static_cast<int32_t>(pkt_amp_sum / pkt_amp_cnt);
            if (mean_amp > 4) {
                uint32_t mad_sum = 0;
                const uint16_t start = 4;
                const uint16_t end = static_cast<uint16_t>(pkt_amp_cnt - 4);
                for (uint16_t i = start; i < end; i++) {
                    int32_t diff = static_cast<int32_t>(pkt_amps[i]) - mean_amp;
                    if (diff < 0) diff = -diff;
                    mad_sum += static_cast<uint32_t>(diff);
                }
                const uint32_t mad = mad_sum / static_cast<uint32_t>(end - start);
                const uint32_t pct = (mad * 100u) / static_cast<uint32_t>(mean_amp);
                am_ripple_pct = static_cast<uint8_t>(std::min<uint32_t>(63u, pct));
            }
        }

        // 4. Per-packet RF power in dBm
        int32_t pkt_db = -128;
        if (pkt_pwr_cnt > 0) {
            const float mean_mag2 = static_cast<float>(pkt_pwr_sum) / static_cast<float>(pkt_pwr_cnt);
            const int8_t rms_amp = static_cast<int8_t>(std::min(127.0f, sqrtf(mean_mag2)));
            pkt_db = static_cast<int32_t>(mag2_to_dbm_8bit_normalized(rms_amp, 0, 1.0f, 50.0f));
        }

        blePacketData.max_dB = pkt_db;
        blePacketData.type = pdu_type;
        blePacketData.size = payload_len;

        blePacketData.macAddress[0] = rb_buf[7];
        blePacketData.macAddress[1] = rb_buf[6];
        blePacketData.macAddress[2] = rb_buf[5];
        blePacketData.macAddress[3] = rb_buf[4];
        blePacketData.macAddress[4] = rb_buf[3];
        blePacketData.macAddress[5] = rb_buf[2];

        // Cap adv data at 30 bytes so data[30..39] carries the 10-byte PQGD forensic trailer
        const uint8_t adv_len = static_cast<uint8_t>(payload_len - 6);
        const uint8_t copy_len = (adv_len > 30) ? 30 : adv_len;
        for (uint8_t i = 0; i < copy_len; i++) {
            blePacketData.data[i] = rb_buf[8 + i];
        }
        blePacketData.dataLen = copy_len;

        const uint32_t cfo_u32 = static_cast<uint32_t>(cfo_hz);
        const uint16_t chp_u16 = static_cast<uint16_t>(chirp_10hz);
        const uint8_t ch_idx = (channel_number >= 37 && channel_number <= 39)
                                   ? static_cast<uint8_t>(channel_number - 37)
                                   : 0u;

        blePacketData.data[30] = GUARD_MAGIC_0;
        blePacketData.data[31] = GUARD_MAGIC_1;
        blePacketData.data[32] = static_cast<uint8_t>(cfo_u32 & 0xFFu);
        blePacketData.data[33] = static_cast<uint8_t>((cfo_u32 >> 8) & 0xFFu);
        blePacketData.data[34] = static_cast<uint8_t>((cfo_u32 >> 16) & 0xFFu);
        blePacketData.data[35] = static_cast<uint8_t>((cfo_u32 >> 24) & 0xFFu);
        blePacketData.data[36] = static_cast<uint8_t>(chp_u16 & 0xFFu);
        blePacketData.data[37] = static_cast<uint8_t>((chp_u16 >> 8) & 0xFFu);
        blePacketData.data[38] = dev_2khz;
        blePacketData.data[39] = static_cast<uint8_t>((ch_idx << 6) | (am_ripple_pct & 0x3Fu));

        BLEPacketMessage data_message{&blePacketData};
        shared_memory.application_queue.push(data_message);
    }

    resetToDefaultState();
}

void QuartzGuardProcessor::execute(const buffer_c8_t& buffer) {
    if (!configured) return;

    decim_0.execute(buffer, dst_buffer);
    feed_channel_stats(dst_buffer);

    samples_eaten = 0;
    while (samples_eaten < static_cast<int>(dst_buffer.count)) {
        if (parseState == Parse_State_Begin) {
            handleBeginState();
        } else if (parseState == Parse_State_PDU_Header) {
            handlePDUHeaderState(buffer);
        } else {
            handlePDUPayloadState(buffer);
        }
    }
}

void QuartzGuardProcessor::on_message(const Message* const message) {
    if (message->id == Message::ID::BTLERxConfigure) {
        configure(*reinterpret_cast<const BTLERxConfigureMessage*>(message));
    }
}

void QuartzGuardProcessor::configure(const BTLERxConfigureMessage& message) {
    channel_number = message.channel_number;
    crc_init_internal = crc_init_reorder(0x555555u);
    decim_0.configure(taps_BTLE_Dual_PHY.taps);
    access_addr_shift = 0;
    resetToDefaultState();
    configured = true;
}

int main() {
    EventDispatcher event_dispatcher{std::make_unique<QuartzGuardProcessor>()};
    event_dispatcher.run();
    return 0;
}
