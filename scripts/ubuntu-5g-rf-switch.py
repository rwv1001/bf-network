#!/usr/bin/env python3
"""
bf-5g-rf-switch — Control QM-SW-45T 0.1-6GHz SP4T RF Switch(es) via CJMCU FT232H.

Wiring (shared across all SP4T switches, e.g. 2 switches for 2x2 MIMO Poynting):
  FT232H AD0 (D0) -> A on all QM-SW-45T switches
  FT232H AD1 (D1) -> B on all QM-SW-45T switches
  FT232H 3V3 / 5V -> VCC on all QM-SW-45T switches (check switch VCC rating)
  FT232H GND      -> GND on all QM-SW-45T switches

Board -> (A, B) truth table (standard 2-bit SP4T binary):
  Board 1 (RF1): A=0, B=0  (0b00)
  Board 2 (RF2): A=1, B=0  (0b01)
  Board 3 (RF3): A=0, B=1  (0b10)
  Board 4 (RF4): A=1, B=1  (0b11)

Subcommands:
  detect             Check whether a CJMCU FT232H (0403:6014) is connected (JSON)
  set <1|2|3|4>      Select RF1..RF4 on all wired SP4T switches (JSON)
  status             Report FT232H presence and last selected board (JSON)
"""

import json
import os
import sys
from pathlib import Path

FT232H_URL = os.getenv('BF_FT232H_URL', 'ftdi://ftdi:232h/1')
STATE_FILE = Path(os.getenv('BF_RF_STATE_FILE', '/var/lib/bf-5g-rf-board'))


def board_to_ab_bits(board: int, swap_ab: bool = False) -> int:
    """Convert 1-based board index (1..4) to 2-bit GPIO mask on AD0 (A) and AD1 (B)."""
    if board not in (1, 2, 3, 4):
        raise ValueError(f'board must be 1..4, got {board}')
    idx = board - 1
    bit_a = idx & 1          # 0, 1, 0, 1
    bit_b = (idx >> 1) & 1   # 0, 0, 1, 1
    if swap_ab:
        bit_a, bit_b = bit_b, bit_a
    return bit_a | (bit_b << 1)


def _detect_ft232h_usb() -> bool:
    """Check /sys/bus/usb/devices for FTDI FT232H (0403:6014)."""
    usb_root = Path('/sys/bus/usb/devices')
    if not usb_root.exists():
        return False
    for dev in usb_root.iterdir():
        vid_f = dev / 'idVendor'
        pid_f = dev / 'idProduct'
        if vid_f.is_file() and pid_f.is_file():
            try:
                vid = vid_f.read_text().strip().lower()
                pid = pid_f.read_text().strip().lower()
                if vid == '0403' and pid == '6014':
                    return True
            except OSError:
                continue
    return False


def _read_saved_board() -> int:
    try:
        val = int(STATE_FILE.read_text().strip())
        if 1 <= val <= 4:
            return val
    except Exception:
        pass
    return 1


def cmd_detect() -> int:
    found = _detect_ft232h_usb()
    print(json.dumps({'ok': True, 'ft232h_detected': found, 'usb_id': '0403:6014'}))
    return 0


def cmd_status() -> int:
    found = _detect_ft232h_usb()
    board = _read_saved_board()
    print(json.dumps({
        'ok': True,
        'ft232h_detected': found,
        'active_board': board,
        'rf_port': f'RF{board}',
    }))
    return 0


def cmd_set(board_arg: str) -> int:
    try:
        board = int(board_arg)
        swap_ab = os.getenv('BF_RF_SWAP_AB', '0').strip().lower() in ('1', 'true', 'yes')
        mask = board_to_ab_bits(board, swap_ab=swap_ab)
    except ValueError as exc:
        print(json.dumps({'ok': False, 'error': str(exc)}))
        return 2

    if not _detect_ft232h_usb():
        print(json.dumps({'ok': False, 'error': 'CJMCU FT232H (0403:6014) not detected on USB'}))
        return 1

    try:
        from pyftdi.gpio import GpioAsyncController
    except ImportError:
        print(json.dumps({'ok': False, 'error': 'pyftdi not installed (pip install pyftdi)'}))
        return 1

    gpio = GpioAsyncController()
    try:
        # Direction 0x03 => AD0 (A) and AD1 (B) configured as outputs
        gpio.configure(FT232H_URL, direction=0x03)
        gpio.write(mask)
    except Exception as exc:
        print(json.dumps({'ok': False, 'error': f'FT232H write failed: {exc}'}))
        return 1
    finally:
        try:
            gpio.close()
        except Exception:
            pass

    try:
        STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
        STATE_FILE.write_text(f'{board}\n')
    except OSError:
        pass

    print(json.dumps({
        'ok': True,
        'active_board': board,
        'rf_port': f'RF{board}',
        'pin_a': mask & 1,
        'pin_b': (mask >> 1) & 1,
    }))
    return 0


def main(argv) -> int:
    cmd = argv[1] if len(argv) > 1 else 'status'
    if cmd == 'detect':
        return cmd_detect()
    if cmd == 'status':
        return cmd_status()
    if cmd == 'set' and len(argv) >= 3:
        return cmd_set(argv[2])
    print('Usage: bf-5g-rf-switch {detect|status|set <1|2|3|4>}', file=sys.stderr)
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv))
