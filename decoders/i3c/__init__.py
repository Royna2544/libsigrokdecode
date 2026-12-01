##
## This file is part of the libsigrokdecode project.
##
## Copyright (C) 2026 Royna2544
##
## This program is free software; you can redistribute it and/or modify
## it under the terms of the GNU General Public License as published by
## the Free Software Foundation; either version 2 of the License, or
## (at your option) any later version.
##
## This program is distributed in the hope that it will be useful,
## but WITHOUT ANY WARRANTY; without even the implied warranty of
## MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
## GNU General Public License for more details.
##
## You should have received a copy of the GNU General Public License
## along with this program; if not, see <http://www.gnu.org/licenses/>.
##

'''
MIPI I3C is a two-wire (SCL, SDA) serial bus, a successor of I²C. This
decoder handles SDR mode: START/Sr/STOP, addresses with ACK/NACK, data
bytes with the T-bit (odd parity on writes, end of data on reads), common
command codes (CCCs, broadcast and direct) and dynamic address assignment
(ENTDAA: PID, BCR, DCR and the assigned address). HDR modes are shown
when entered and skipped until the HDR exit pattern. Legacy I²C targets
on the bus can be listed in an option so their transfers use I²C ACKs.
'''

from .pd import Decoder
