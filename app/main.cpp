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

#include "ui.hpp"
#include "ui_quartz_guard.hpp"
#include "ui_navigation.hpp"
#include "external_app.hpp"

namespace ui::external_app::quartz_guard {

void initialize_app(ui::NavigationView& nav) {
    nav.push<QuartzGuardView>();
}

}  // namespace ui::external_app::quartz_guard

extern "C" {

__attribute__((section(".external_app.app_quartz_guard.application_information"), used))
application_information_t _application_information_quartz_guard = {
    /*.memory_location = */ (uint8_t*)0x00000000,
    /*.externalAppEntry = */ ui::external_app::quartz_guard::initialize_app,
    /*.header_version = */ CURRENT_HEADER_VERSION,
    /*.app_version = */ VERSION_MD5,

    /*.app_name = */ "Quartz Guard",
    // 16x16 shield with central crystal/exclamation glyph (LSB-first)
    /*.bitmap_data = */ {
        0x80, 0x01,
        0xE0, 0x07,
        0xF8, 0x1F,
        0xFE, 0x7F,
        0x06, 0x60,
        0x86, 0x61,
        0x86, 0x61,
        0x86, 0x61,
        0x86, 0x61,
        0x0C, 0x30,
        0x8C, 0x31,
        0x18, 0x18,
        0x30, 0x0C,
        0x60, 0x06,
        0xC0, 0x03,
        0x80, 0x01,
    },
    /*.icon_color = */ ui::Color::orange().v,
    /*.menu_location = */ app_location_t::RX,
    /*.desired_menu_position = */ -1,

    /*.m4_app_tag = */ {'P', 'Q', 'G', 'D'},
    /*.m4_app_offset = */ 0x00000000,
};

}  // extern "C"
