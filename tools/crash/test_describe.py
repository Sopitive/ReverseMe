"""Checks for evidence-based crash roles. Run with python3 -m unittest discover -s tools/crash."""
import unittest

from describe import function_role


class CrashRoleTests(unittest.TestCase):
    def test_new_spelling_in_unnamed_function(self):
        role, clue = function_role('sub_1000', 'void f() { emit("CONNECTIONREPLY"); }')
        self.assertIn('connection response', role)
        self.assertIn('CONNECTIONREPLY', clue)

    def test_matching_string_and_name(self):
        role, clue = function_role('DeliverSignal', 'void f() { trace("DispatchSignal"); }')
        self.assertIn('callback', role)
        self.assertIn('DispatchSignal', clue)

    def test_disagreeing_strings_in_unknown_function(self):
        body = 'void f() { trace("MixAudioBuffer"); trace("ParseAssetHeader"); }'
        self.assertEqual(function_role('sub_1000', body), ('',''))

    def test_file_path_is_not_a_role(self):
        self.assertEqual(function_role('sub_1000', 'void f() { log("/src/MixAudioBuffer.cc"); }'), ('',''))

    def test_ordinary_arithmetic_stays_identifiable(self):
        self.assertIn('divides', function_role('sub_1000','int f() { return a1 / a2; }')[0])


class CrashEvidenceTests(unittest.TestCase):
    def test_casebook_caller_agreement(self):
        from describe import matching_case
        sig=dict(build='game-v1',code='1',site='raise+1',access='',instruction='nop',
                 statement='',callers=['report','fatal','allocator','reallocate'])
        row=dict(signature=sig,cause='allocator',min_caller_agreement=.75)
        self.assertEqual(matching_case(dict(sig,callers=['report','fatal','allocator','other']),[row]),'allocator')
        different=dict(sig,callers=['report','fatal','renderer','resize'])
        self.assertIsNone(matching_case(different,[row]))
        self.assertEqual(matching_case(different,[dict(signature=sig,cause='legacy')]),'legacy')

    def test_companion_identity_and_stack_alignment(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from describe import unreal_context
        with TemporaryDirectory() as tmp:
            folder=Path(tmp)
            path=folder/'UE4Minidump.dmp'
            modules=[(0x140000000,4096,0,'game.exe')]
            def read(pid=1,site='game.exe+0xA'):
                return unreal_context(path,dict(pid=pid),modules,site)
            self.assertEqual(read(),{})
            xml=folder/'CrashContext.runtime-xml'
            def write(guid):
                xml.write_text(f'<root><RuntimeProperties><CrashGUID>{guid}</CrashGUID>'
                               '<ProcessId>1</ProcessId><ErrorMessage>Resize failed</ErrorMessage>'
                               '<PCallStack>game 0x40000000 + A\ngame 0x40000000 + B</PCallStack>'
                               '</RuntimeProperties></root>')
            write('unrelated')
            self.assertEqual(read(),{})
            write(folder.name)
            self.assertEqual(read(pid=2),{})
            self.assertEqual(read(),dict(engine_message='Resize failed',caller='game.exe+0xB'))
            self.assertNotIn('caller',read(site='game.exe+0xC'))
