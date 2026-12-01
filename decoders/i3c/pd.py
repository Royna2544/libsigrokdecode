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

import sigrokdecode as srd

'''
OUTPUT_PYTHON format:

Packet:
[<ptype>, <pdata>]

<ptype>, <pdata>:
 - 'START', None
 - 'START REPEAT', None
 - 'STOP', None
 - 'ADDRESS READ', <7-bit address>
 - 'ADDRESS WRITE', <7-bit address>
 - 'ACK', None
 - 'NACK', None
 - 'CCC', <command code>
 - 'DATA READ', <byte>
 - 'DATA WRITE', <byte>
 - 'DAA', (<48-bit PID>, <BCR>, <DCR>, <assigned dynamic address>)
 - 'HDR', <HDR mode number 0..7>
 - 'HDR EXIT', None

Data bytes are followed by a T-bit: odd parity on writes; on reads 1 means
more data follows and 0 the end of data. Bytes to targets listed in the
'i2c_addresses' option are followed by an I²C ACK/NACK instead.
'''

BROADCAST = 0x7e
CCC_ENTDAA = 0x07

# MIPI I3C Basic common command codes.
ccc_names = {
    0x00: 'ENEC', 0x01: 'DISEC', 0x02: 'ENTAS0', 0x03: 'ENTAS1',
    0x04: 'ENTAS2', 0x05: 'ENTAS3', 0x06: 'RSTDAA', 0x07: 'ENTDAA',
    0x08: 'DEFTGTS', 0x09: 'SETMWL', 0x0a: 'SETMRL', 0x0b: 'ENTTM',
    0x12: 'ENDXFER',
    0x20: 'ENTHDR0', 0x21: 'ENTHDR1', 0x22: 'ENTHDR2', 0x23: 'ENTHDR3',
    0x24: 'ENTHDR4', 0x25: 'ENTHDR5', 0x26: 'ENTHDR6', 0x27: 'ENTHDR7',
    0x28: 'SETXTIME', 0x29: 'SETAASA', 0x2a: 'RSTACT',
    0x80: 'ENEC', 0x81: 'DISEC', 0x82: 'ENTAS0', 0x83: 'ENTAS1',
    0x84: 'ENTAS2', 0x85: 'ENTAS3', 0x87: 'SETDASA', 0x88: 'SETNEWDA',
    0x89: 'SETMWL', 0x8a: 'SETMRL', 0x8b: 'GETMWL', 0x8c: 'GETMRL',
    0x8d: 'GETPID', 0x8e: 'GETBCR', 0x8f: 'GETDCR', 0x90: 'GETSTATUS',
    0x91: 'GETACCCR', 0x92: 'ENDXFER', 0x94: 'GETMXDS', 0x95: 'GETCAPS',
    0x98: 'SETXTIME', 0x99: 'GETXTIME', 0x9a: 'RSTACT',
}

hdr_names = {0: 'HDR-DDR', 1: 'HDR-TSP', 2: 'HDR-TSL', 3: 'HDR-BT'}

class Ann:
    START, START_REPEAT, STOP, ACK, NACK, BIT, ADDRESS_READ, ADDRESS_WRITE, \
    CCC, DATA_READ, DATA_WRITE, T_BIT, DAA, HDR, WARN = range(15)

class St:
    IDLE, ADDR, ADDR_ACK, CCC, CCC_T, DATA, DATA_T, I2C_DATA, I2C_ACK, \
    DAA_ID, DAA_ADDR, DAA_ACK, WAIT, HDR = range(14)

# Number of bits of each bit-collecting state.
field_bits = {
    St.ADDR: 8, St.ADDR_ACK: 1, St.CCC: 8, St.CCC_T: 1, St.DATA: 8,
    St.DATA_T: 1, St.I2C_DATA: 8, St.I2C_ACK: 1, St.DAA_ID: 64,
    St.DAA_ADDR: 8, St.DAA_ACK: 1,
}

def odd_parity_ok(value, parity_bit):
    return (bin(value).count('1') + parity_bit) % 2 == 1

def parse_addresses(text):
    addrs = set()
    for tok in text.replace(',', ' ').split():
        try:
            addrs.add(int(tok, 16))
        except ValueError:
            pass
    return addrs

class Decoder(srd.Decoder):
    api_version = 3
    id = 'i3c'
    name = 'I3C'
    longname = 'MIPI Improved Inter-Integrated Circuit'
    desc = 'Two-wire serial bus (SDR mode), successor of I²C.'
    license = 'gplv2+'
    inputs = ['logic']
    outputs = ['i3c']
    tags = ['Embedded/industrial']
    channels = (
        {'id': 'scl', 'name': 'SCL', 'desc': 'Serial clock line'},
        {'id': 'sda', 'name': 'SDA', 'desc': 'Serial data line'},
    )
    options = (
        {'id': 'i2c_addresses', 'desc': 'Legacy I²C target addresses (hex)',
            'default': ''},
    )
    annotations = (
        ('start', 'Start condition'),
        ('repeat-start', 'Repeat start condition'),
        ('stop', 'Stop condition'),
        ('ack', 'ACK'),
        ('nack', 'NACK'),
        ('bit', 'Bit'),
        ('address-read', 'Address read'),
        ('address-write', 'Address write'),
        ('ccc', 'Common command code'),
        ('data-read', 'Data read'),
        ('data-write', 'Data write'),
        ('t-bit', 'Transition bit'),
        ('daa', 'Dynamic address assignment'),
        ('hdr', 'HDR mode'),
        ('warning', 'Warning'),
    )
    annotation_rows = (
        ('bits', 'Bits', (Ann.BIT,)),
        ('addr-data', 'Address/data', (Ann.START, Ann.START_REPEAT, Ann.STOP,
            Ann.ACK, Ann.NACK, Ann.ADDRESS_READ, Ann.ADDRESS_WRITE, Ann.CCC,
            Ann.DATA_READ, Ann.DATA_WRITE, Ann.T_BIT)),
        ('daa-fields', 'Dynamic addressing', (Ann.DAA,)),
        ('hdr-modes', 'HDR', (Ann.HDR,)),
        ('warnings', 'Warnings', (Ann.WARN,)),
    )

    def __init__(self):
        self.reset()

    def reset(self):
        self.state = St.IDLE
        self.bits = []
        self.field_ss = 0
        self.last_rise = None
        self.bitwidth = 0
        self.addr = 0
        self.rnw = 0
        self.daa = False
        self.ccc = None
        self.pid = self.bcr = self.dcr = 0
        self.hdr_ss = 0
        self.hdr_count = 0

    def start(self):
        self.out_python = self.register(srd.OUTPUT_PYTHON)
        self.out_ann = self.register(srd.OUTPUT_ANN)
        self.legacy = parse_addresses(self.options['i2c_addresses'])

    def putg(self, ss, es, cls, texts):
        self.put(ss, es, self.out_ann, [cls, texts])

    def putp(self, ss, es, data):
        self.put(ss, es, self.out_python, data)

    def field_value(self, first, count):
        v = 0
        for b in self.bits[first:first + count]:
            v = (v << 1) | b[0]
        return v

    def handle_start(self, repeated):
        ss = es = self.samplenum
        if repeated:
            self.putp(ss, es, ['START REPEAT', None])
            self.putg(ss, es, Ann.START_REPEAT, ['Start repeat', 'Sr'])
        else:
            self.putp(ss, es, ['START', None])
            self.putg(ss, es, Ann.START, ['Start', 'S'])
            self.daa = False
        self.ccc = None
        self.bits = []
        self.last_rise = None
        self.state = St.ADDR

    def handle_stop(self):
        ss = es = self.samplenum
        self.putp(ss, es, ['STOP', None])
        self.putg(ss, es, Ann.STOP, ['Stop', 'P'])
        self.daa = False
        self.ccc = None
        self.bits = []
        self.last_rise = None
        self.state = St.IDLE

    def put_ack(self, ss, es, value):
        if value == 0:
            self.putp(ss, es, ['ACK', None])
            self.putg(ss, es, Ann.ACK, ['ACK', 'A'])
        else:
            self.putp(ss, es, ['NACK', None])
            self.putg(ss, es, Ann.NACK, ['NACK', 'N'])

    def put_byte(self, ss, es, rnw, value):
        if rnw:
            self.putp(ss, es, ['DATA READ', value])
            self.putg(ss, es, Ann.DATA_READ, ['Data read: %02X' % value,
                'DR: %02X' % value, '%02X' % value])
        else:
            self.putp(ss, es, ['DATA WRITE', value])
            self.putg(ss, es, Ann.DATA_WRITE, ['Data write: %02X' % value,
                'DW: %02X' % value, '%02X' % value])

    def put_parity(self, ss, es, value, t):
        if odd_parity_ok(value, t):
            self.putg(ss, es, Ann.T_BIT, ['T: parity OK', 'T'])
        else:
            self.putg(ss, es, Ann.T_BIT, ['T: parity error', 'T: err', 'T'])
            self.putg(ss, es, Ann.WARN, ['Parity error'])

    def handle_field(self):
        # All bits of the current field were received.
        st = self.state
        ss = self.field_ss
        es = self.samplenum + self.bitwidth
        value = self.field_value(0, len(self.bits))

        if st == St.ADDR:
            self.addr, self.rnw = value >> 1, value & 1
            cmd = 'ADDRESS READ' if self.rnw else 'ADDRESS WRITE'
            cls = Ann.ADDRESS_READ if self.rnw else Ann.ADDRESS_WRITE
            rw = 'read' if self.rnw else 'write'
            self.putp(ss, es, [cmd, self.addr])
            if self.addr == BROADCAST:
                self.putg(ss, es, cls, ['Broadcast address %s: 7E' % rw,
                    'A%s: 7E' % rw[0].upper(), '7E'])
            else:
                self.putg(ss, es, cls, ['Address %s: %02X' % (rw, self.addr),
                    'A%s: %02X' % (rw[0].upper(), self.addr),
                    '%02X' % self.addr])
            self.state = St.ADDR_ACK
        elif st == St.ADDR_ACK:
            self.put_ack(ss, es, value)
            if value != 0:
                if self.daa and self.addr == BROADCAST and self.rnw:
                    self.putg(ss, es, Ann.DAA, ['No more targets', 'End'])
                    self.daa = False
                self.state = St.WAIT
            elif self.addr == BROADCAST and not self.rnw:
                self.state = St.CCC
            elif self.addr == BROADCAST:
                self.state = St.DAA_ID if self.daa else St.WAIT
            elif self.addr in self.legacy:
                self.state = St.I2C_DATA
            else:
                self.state = St.DATA
        elif st == St.CCC:
            self.ccc = value
            kind = 'Direct' if value >= 0x80 else 'Broadcast'
            name = ccc_names.get(value, '0x%02X' % value)
            self.putp(ss, es, ['CCC', value])
            self.putg(ss, es, Ann.CCC, ['%s CCC: %s (%02X)' % (kind, name, value),
                'CCC: %s' % name, name])
            self.state = St.CCC_T
        elif st == St.CCC_T:
            self.put_parity(ss, es, self.ccc, value)
            if self.ccc == CCC_ENTDAA:
                self.daa = True
                self.state = St.WAIT
            elif 0x20 <= self.ccc <= 0x27:
                mode = self.ccc - 0x20
                name = hdr_names.get(mode, 'HDR%d' % mode)
                self.putp(ss, es, ['HDR', mode])
                self.putg(ss, es, Ann.HDR, ['Enter %s mode' % name, name, 'HDR'])
                self.hdr_ss = self.samplenum
                self.hdr_count = 0
                self.state = St.HDR
            else:
                # Broadcast data or a direct CCC's defining byte.
                self.rnw = 0
                self.state = St.DATA
        elif st == St.DATA:
            self.byte = value
            self.put_byte(ss, es, self.rnw, value)
            self.state = St.DATA_T
        elif st == St.DATA_T:
            if not self.rnw:
                self.put_parity(ss, es, self.byte, value)
                self.state = St.DATA
            elif value:
                self.putg(ss, es, Ann.T_BIT, ['T: more data', 'T: more', 'T'])
                self.state = St.DATA
            else:
                self.putg(ss, es, Ann.T_BIT, ['T: end of data', 'T: end', 'T'])
                self.state = St.WAIT
        elif st == St.I2C_DATA:
            self.put_byte(ss, es, self.rnw, value)
            self.state = St.I2C_ACK
        elif st == St.I2C_ACK:
            self.put_ack(ss, es, value)
            self.state = St.I2C_DATA if value == 0 else St.WAIT
        elif st == St.DAA_ID:
            self.pid = self.field_value(0, 48)
            self.bcr = self.field_value(48, 8)
            self.dcr = self.field_value(56, 8)
            b = self.bits
            self.putg(b[0][1], b[48][1], Ann.DAA, ['PID: %012X' % self.pid,
                'PID', 'P'])
            self.putg(b[48][1], b[56][1], Ann.DAA, ['BCR: %02X' % self.bcr,
                'BCR', 'B'])
            self.putg(b[56][1], es, Ann.DAA, ['DCR: %02X' % self.dcr,
                'DCR', 'D'])
            self.state = St.DAA_ADDR
        elif st == St.DAA_ADDR:
            da, par = value >> 1, value & 1
            self.putp(ss, es, ['DAA', (self.pid, self.bcr, self.dcr, da)])
            self.putg(ss, es, Ann.DAA, ['Dynamic address: %02X' % da,
                'DA: %02X' % da, '%02X' % da])
            if not odd_parity_ok(da, par):
                self.putg(ss, es, Ann.WARN, ['Dynamic address parity error'])
            self.state = St.DAA_ACK
        elif st == St.DAA_ACK:
            self.put_ack(ss, es, value)
            self.state = St.WAIT
        self.bits = []

    def handle_bit(self, sda):
        if self.last_rise is not None:
            self.bitwidth = self.samplenum - self.last_rise
        self.last_rise = self.samplenum
        if self.state == St.WAIT:
            return
        if not self.bits:
            self.field_ss = self.samplenum
        self.bits.append((sda, self.samplenum))
        self.putg(self.samplenum, self.samplenum + self.bitwidth, Ann.BIT,
            ['%d' % sda])
        if len(self.bits) == field_bits[self.state]:
            self.handle_field()

    def handle_hdr(self):
        # Skip HDR traffic until the HDR exit pattern: four falling SDA
        # edges while SCL is low.
        self.wait([{0: 'l', 1: 'f'}, {0: 'e'}])
        if self.matched[1]:
            self.hdr_count = 0
            return
        self.hdr_count += 1
        if self.hdr_count < 4:
            return
        self.putp(self.hdr_ss, self.samplenum, ['HDR EXIT', None])
        self.putg(self.hdr_ss, self.samplenum, Ann.HDR,
            ['HDR exit pattern', 'HDR exit', 'X'])
        self.bits = []
        self.last_rise = None
        self.state = St.WAIT

    def decode(self):
        while True:
            if self.state == St.IDLE:
                self.wait({0: 'h', 1: 'f'})
                self.handle_start(False)
            elif self.state == St.HDR:
                self.handle_hdr()
            else:
                (scl, sda) = self.wait([{0: 'r'}, {0: 'h', 1: 'f'},
                    {0: 'h', 1: 'r'}])
                if self.matched[0]:
                    self.handle_bit(sda)
                elif self.matched[1]:
                    self.handle_start(True)
                elif self.matched[2]:
                    self.handle_stop()
