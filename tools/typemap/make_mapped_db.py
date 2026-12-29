#!/usr/bin/env python3
"""make_mapped_db.py -- recreate, in a SCRATCH COPY of an IDA database, the kind of type mapping a user
does by hand (the c_bitstream family on halo3.dll), so the import / decompile can be tested against what
Hex-Rays prints for the same mapping.

    ~/.cache/reverseme/idavenv/bin/python tools/typemap/make_mapped_db.py SRC_COPY.i64 DST.i64 [extra-map.json]

SRC must be a copy (never the user's database).  The mapping is a list of declarations plus
{rva, name, proto} records; the default one is the halo3 bitstream mapping (MAPPING below).
"""
import json, os, shutil, sys

DECLS = r"""
struct c_bitstream::s_bitstream_stack_entry
{
  int m_stream_flags;
  int current_stream_bit_position;
  unsigned __int64 accumulator;
  int accumulator_bit_count;
  int m_a;
  int m_b;
  int m_c;
};
struct c_bitstream
{
  unsigned __int8 *m_data;
  unsigned __int8 *m_data_max;
  int m_data_size_bytes;
  int m_data_size_alignment;
  int m_state;
  bool m_data_error_detected;
  c_bitstream::s_bitstream_stack_entry m_bitstream_data;
  int m_potential_bit_position;
  int m_position_stack_depth;
  c_bitstream::s_bitstream_stack_entry m_position_stack[4];
  int m_number_of_bits_rewound;
  int m_number_of_position_resets;
};
"""

MAPPING = [
    {"rva": 0x110FF0, "name": "c_bitstream::write_bits_internal",
     "proto": "void __fastcall f(c_bitstream *this, const void *data, unsigned int size_in_bits)"},
    {"rva": 0x1111E0, "name": "c_bitstream::write_integer",
     "proto": "void __fastcall f(c_bitstream *this, unsigned __int64 value, int size_in_bits)"},
    {"rva": 0x75508, "name": "c_network_message_election_refuse::encode",
     "proto": "void __fastcall f(c_bitstream *packet, int message_storage_size, const void *message_storage)"},
]


def main():
    src, dst = sys.argv[1], sys.argv[2]
    mapping = MAPPING
    if len(sys.argv) > 3:
        mapping = MAPPING + json.load(open(sys.argv[3]))   # extra entries (find_bitstream_users.py)
    if os.path.abspath(src).startswith("/mnt/") or os.path.abspath(dst).startswith("/mnt/"):
        raise SystemExit("refusing: SRC and DST must be scratch copies, never the user's database or its folder")
    shutil.copyfile(src, dst)
    os.environ.setdefault("IDADIR", os.path.expanduser("~/ida-pro-9.3"))
    import idapro
    idapro.open_database(dst, run_auto_analysis=False)
    import ida_typeinf, ida_name, ida_funcs, idc
    base = idc.get_inf_attr(idc.INF_MIN_EA) if False else 0
    import ida_nalt
    base = ida_nalt.get_imagebase()
    errs = idc.parse_decls(DECLS, idc.PT_SIL)
    print("parse_decls errors:", errs)
    for m in mapping:
        ea = base + m["rva"]
        if m.get("name"):
            ok = ida_name.set_name(ea, m["name"], ida_name.SN_NOCHECK | ida_name.SN_FORCE)
            print("name", hex(ea), m["name"], ok)
        if m.get("proto"):
            p = m["proto"].replace(" f(", " %s(" % m["name"], 1) if m.get("name") else m["proto"]
            ok = idc.SetType(ea, p + ";")
            print("type", hex(ea), ok)
    idapro.close_database(save=True)


main()
