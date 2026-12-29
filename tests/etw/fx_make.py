"""tests/etw/fx_make.py <outdir>: writes wevt.bin (WEVT_TEMPLATE), msg.bin (MESSAGETABLE) and the shared constants for fx_etw.c."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fx_wevt

GUID = '8c4a1b2d-3e5f-4a60-9b7c-0d1e2f3a4b5c'
KW = 0x8000000000000000
SPEC = dict(
    guid=GUID, name='Contoso-Fixture-Provider', msgid=0x90000001,
    channels=[('Contoso-Fixture-Provider/Operational', 16, 0, 0x90000002)],
    levels=[(2, 0x50000002, 'win:Error'), (4, 0x50000004, 'win:Informational')],
    opcodes=[(1, 0, 0x30000001, 'win:Start'), (2, 0, 0x30000002, 'win:Stop')],
    tasks=[(1, 0x70000001, 'Session'), (2, 0x70000002, 'Transfer')],
    keywords=[(1, 0x20000001, 'Session'), (2, 0x20000002, 'Failures')],
    maps=[('SessionKind', [(0, 0xd0000001), (1, 0xd0000002)])],
    templates=[
        ('start', 'a0000000-0000-4000-8000-000000000001', [('UserId', 8, 8, 0, 0, 0, None), ('Kind', 8, 8, 0, 0, 0, 'SessionKind'), ('Path', 1, 1, 0, 0, 0, None)]),
        ('fail', 'a0000000-0000-4000-8000-000000000002', [('Status', 20, 18, 0, 0, 0, None), ('Reason', 1, 1, 0, 0, 0, None)]),
        ('data', 'a0000000-0000-4000-8000-000000000003', [('Count', 8, 8, 0, 0, 0, None), ('Blob', 14, 15, 4, 0, 0, None), ('Pad', 4, 4, 0x10, 0, 0, None)])],
    events=[
        dict(id=1, version=0, channel=16, level=4, opcode=1, task=1, keywords=KW | 1, msgid=1, template='tmpl_start', opcode_ref='opco0', level_ref='levl1', task_ref='task0', keyword_ref='keyw0', channel_ref='chan0'),
        dict(id=2, version=1, channel=16, level=2, opcode=0, task=1, keywords=KW | 2, msgid=2, template='tmpl_fail', level_ref='levl0', task_ref='task0', keyword_ref='keyw1', channel_ref='chan0'),
        dict(id=3, version=0, channel=16, level=4, opcode=0, task=2, keywords=KW | 1, msgid=3, template='tmpl_data', level_ref='levl1', task_ref='task1', keyword_ref='keyw0', channel_ref='chan0')])
MSGS = {1: 'Session %1 started for user %2.', 2: 'Session failed: %1 (%2).', 3: 'Transferred %1 bytes.', 0x90000001: 'Contoso Fixture Provider', 0x90000002: 'Operational',
        0x50000002: 'Error', 0x50000004: 'Information', 0x30000001: 'Start', 0x30000002: 'Stop', 0x70000001: 'Session', 0x70000002: 'Transfer',
        0x20000001: 'Session', 0x20000002: 'Failures', 0xd0000001: 'Interactive', 0xd0000002: 'Service'}

if __name__ == '__main__':
    out = sys.argv[1]; os.makedirs(out, exist_ok=True)
    open(os.path.join(out, 'wevt.bin'), 'wb').write(fx_wevt.build(SPEC))
    open(os.path.join(out, 'msg.bin'), 'wb').write(fx_wevt.messagetable(MSGS))
