import json
import unittest
from pathlib import Path
from unittest.mock import patch, Mock

from hri_cli.cli import run_elf_info, run_inspect, run_pe_info


class CliProtocolTests(unittest.TestCase):
    @patch("hri_cli.cli.subprocess.run")
    def test_builds_manifest(self, run):
        run.return_value = Mock(returncode=0, stdout="HRI1\n" + ("a" * 64) + "\n12\nelf64_le\n", stderr="")
        result = run_inspect(Path("fixture.bin"), 100, Path("."))
        encoded = json.dumps(result, sort_keys=True, separators=(",", ":"))
        self.assertIn('"sha256":"' + ("a" * 64) + '"', encoded)
        self.assertIn('"size_bytes":12', encoded)
        self.assertFalse(result["analysis"]["sample_executed"])
        self.assertFalse(result["analysis"]["network_accessed"])

    @patch("hri_cli.cli.subprocess.run")
    def test_rejects_bad_core_protocol(self, run):
        run.return_value = Mock(returncode=0, stdout="HRI1\nnot-a-digest\n12\nelf64_le\n", stderr="")
        with self.assertRaisesRegex(RuntimeError, "E_CORE_PROTOCOL"):
            run_inspect(Path("fixture.bin"), 100, Path("."))


    @patch("hri_cli.cli.subprocess.run")
    def test_rejects_non_numeric_size(self, run):
        run.return_value = Mock(returncode=0, stdout="HRI1\n" + ("a" * 64) + "\n12x\nelf64_le\n", stderr="")
        with self.assertRaisesRegex(RuntimeError, "E_CORE_PROTOCOL"):
            run_inspect(Path("fixture.bin"), 100, Path("."))

    @patch("hri_cli.cli.subprocess.run")
    def test_rejects_unknown_signature(self, run):
        run.return_value = Mock(returncode=0, stdout="HRI1\n" + ("a" * 64) + "\n12\nunknown-format\n", stderr="")
        with self.assertRaisesRegex(RuntimeError, "E_CORE_PROTOCOL"):
            run_inspect(Path("fixture.bin"), 100, Path("."))

    def test_rejects_negative_limit(self):
        with self.assertRaisesRegex(ValueError, "non-negative"):
            run_inspect(Path("fixture.bin"), -1, Path("."))


    @patch.dict("os.environ", {"HRI_CORE_BIN": "hri-core-test"})
    @patch("hri_cli.cli.subprocess.run")
    def test_uses_installed_core_and_absolute_input_path(self, run):
        run.return_value = Mock(returncode=0, stdout="HRI1\n" + ("b" * 64) + "\n4\nunknown\n", stderr="")
        run_inspect(Path("fixture.bin"), 100, Path("/not/a/source/tree"))
        command = run.call_args.args[0]
        self.assertEqual(command[0], "hri-core-test")
        self.assertEqual(command[1], "inspect")
        self.assertTrue(Path(command[2]).is_absolute())


    @patch("hri_cli.cli.subprocess.run")
    def test_rejects_extra_protocol_output(self, run):
        run.return_value = Mock(returncode=0, stdout="HRI1\n" + ("a" * 64) + "\n12\nunknown\nextra\n", stderr="")
        with self.assertRaisesRegex(RuntimeError, "E_CORE_PROTOCOL"):
            run_inspect(Path("fixture.bin"), 100, Path("."))

    @patch("hri_cli.cli.subprocess.run")
    def test_preserves_core_error_code(self, run):
        run.return_value = Mock(returncode=2, stdout="", stderr="E_TOO_LARGE\n")
        with self.assertRaisesRegex(RuntimeError, "E_TOO_LARGE"):
            run_inspect(Path("fixture.bin"), 100, Path("."))

    @patch("hri_cli.cli.subprocess.run")
    def test_parses_elf_info_protocol(self, run):
        run.return_value = Mock(
            returncode=0,
            stdout="HRI-ELF1\nELF64\nlittle\n62\n2\n0x400000\n3\n12\n4\n2\n",
            stderr="",
        )
        result = run_elf_info(Path("fixture.elf"), 1024, Path("."))
        self.assertEqual(result["analysis"]["class"], "ELF64")
        self.assertEqual(result["analysis"]["machine_id"], 62)
        self.assertEqual(result["analysis"]["entry_point"], "0x400000")
        self.assertFalse(result["analysis"]["sample_executed"])

    @patch("hri_cli.cli.subprocess.run")
    def test_rejects_malformed_elf_info_protocol(self, run):
        run.return_value = Mock(returncode=0, stdout="HRI-ELF1\nELF64\nlittle\n62\n2\n0xGG\n3\n12\n4\n2\n", stderr="")
        with self.assertRaisesRegex(RuntimeError, "E_ELF_PROTOCOL"):
            run_elf_info(Path("fixture.elf"), 1024, Path("."))



    @patch("hri_cli.cli.subprocess.run")
    def test_rejects_elf_limit_above_hard_cap(self, run):
        with self.assertRaisesRegex(ValueError, "cannot exceed 67108864"):
            run_elf_info(Path("fixture.elf"), 67_108_865, Path("."))
        run.assert_not_called()



    @patch("hri_cli.cli.subprocess.run")
    def test_parses_pe_info_protocol(self, run):
        run.return_value = Mock(
            returncode=0,
            stdout="HRI-PE1\nPE32\n332\n1\n258\n0x1234\n0x400000\n3\n0\n",
            stderr="",
        )
        result = run_pe_info(Path("fixture.exe"), 1024, Path("."))
        self.assertEqual(result["analysis"]["class"], "PE32")
        self.assertEqual(result["analysis"]["machine_id"], 332)
        self.assertEqual(result["analysis"]["entry_point_rva"], "0x1234")
        self.assertFalse(result["analysis"]["sample_executed"])

    @patch("hri_cli.cli.subprocess.run")
    def test_rejects_malformed_pe_info_protocol(self, run):
        run.return_value = Mock(
            returncode=0,
            stdout="HRI-PE1\nPE32\n332\n1\n258\n0xGG\n0x400000\n3\n0\n",
            stderr="",
        )
        with self.assertRaisesRegex(RuntimeError, "E_PE_PROTOCOL"):
            run_pe_info(Path("fixture.exe"), 1024, Path("."))

    @patch("hri_cli.cli.subprocess.run")
    def test_rejects_pe_limit_above_hard_cap(self, run):
        with self.assertRaisesRegex(ValueError, "cannot exceed 67108864"):
            run_pe_info(Path("fixture.exe"), 67_108_865, Path("."))
        run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
