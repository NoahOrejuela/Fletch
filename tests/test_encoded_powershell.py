"""The encoded-powershell skill: its patterns tell a launcher from a management job on the logs, not only on paper."""

import unittest
from pathlib import Path

from fletch import config
from fletch.evidence import split_lines

import fletch

DATA = Path(fletch.__file__).parent / "data" / "operator"
SKILLS = config.load(DATA).skills
PS = r'Image="C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"'
CODE = "SQBmACgAJABQAFMAVgBFAFIAUwBpAE8AbgBUAGEAQgBsAEUALgBQAFMA"


def answers(lines):
    return {n.name for n in SKILLS["encoded-powershell"].tree.nodes.values() if n.check and any(map(n.check.search, lines))}


class Patterns(unittest.TestCase):
    def test_the_samples(self):
        for name, want in (("wks12_invoice", {"Q1", "Q2", "Q3", "Q4"}), ("app07_nightly", {"Q1", "Q3"})):
            with self.subTest(name=name):
                self.assertEqual(answers(split_lines((DATA / "sample_logs" / f"{name}.log").read_text(encoding="utf-8"))), want)

    def test_no_other_sample_shows_an_encoded_command(self):
        for p in (DATA / "sample_logs").glob("*.log"):
            if p.stem not in ("wks12_invoice", "app07_nightly"):
                self.assertNotIn("Q1", answers(split_lines(p.read_text(encoding="utf-8"))), p.name)

    def test_the_shapes_of_a_recorded_empire_attack(self):
        for line, want in (
                (f'EventID=1 ProcessCreate {PS} CommandLine="powershell.exe" -noP -sta -w 1 -enc {CODE}" '
                 r'ParentImage="C:\Windows\System32\wscript.exe"', {"Q1", "Q4"}),
                (rf'EventID=7045 ServiceInstalled ServiceName="Updater" ImagePath="%COMSPEC% /C start /b C:\Windows\System32'
                 rf'\WindowsPowershell\v1.0\powershell -noP -sta -w 1 -enc {CODE}"', {"Q1", "Q4"}),
                ("""PowerShell EventID=4104 ScriptBlockText="$x=[rEF].ASseMBly...('cachedGroupPolicySettings','N'""", {"Q2"}),
                (f'EventID=3 NetworkConnect {PS} DestinationIp="10.10.10.5" DestinationPort="80"', {"Q3"})):
            with self.subTest(line=line[:50]):
                self.assertEqual(answers([line]), want)

    def test_what_only_looks_alike(self):
        for line in (f'EventID=1 ProcessCreate {PS} CommandLine="powershell.exe -ExecutionPolicy Bypass -File C:\\x\\backup.ps1"',
                     f'EventID=3 NetworkConnect {PS} DestinationIp="127.0.0.1" DestinationPort="80"',
                     f'EventID=11 FileCreate {PS} TargetFilename="C:\\x\\notes on AmsiUtils.txt"'):
            with self.subTest(line=line[:50]):
                self.assertEqual(answers([line]), set())

    def test_fruitshell_no_longer_claims_every_powershell_process(self):
        self.assertFalse(SKILLS["fruitshell"].matches(f"EventID=1 ProcessCreate {PS}"))


if __name__ == "__main__":
    unittest.main()
