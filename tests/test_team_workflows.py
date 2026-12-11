from __future__ import annotations

import unittest
from pathlib import Path
from unittest.mock import patch

from scope_scanner import cli
from scope_scanner.modules import ScanModule
from scope_scanner.orchestrator import ExecutionPhase, filter_execution_plan


class TeamWorkflowTests(unittest.TestCase):
    def test_blue_plan_excludes_active_modules(self) -> None:
        modules = [
            ScanModule("nmap", "quick", None, False, lambda _: None),
            ScanModule("fuzzing", "standard", None, False, lambda _: None),
            ScanModule("nikto", "deep", None, False, lambda _: None),
            ScanModule("cloud-audit", "standard", None, False, lambda _: None),
            ScanModule("apt-simulation", "standard", None, False, lambda _: None),
        ]
        plan = [ExecutionPhase("test", tuple(modules))]
        filtered = filter_execution_plan(plan, "blue")
        self.assertEqual([module.name for module in filtered[0].modules], ["nmap", "cloud-audit"])

    def test_interactive_blue_defaults(self) -> None:
        args = cli.build_parser().parse_args([])
        answers = iter(["2", "example.com", "", "direct", "previous.json", "n"])
        with patch("builtins.input", side_effect=lambda _="": next(answers)):
            cli._interactive(args)
        self.assertEqual(args.team, "blue")
        self.assertEqual(args.profile, "standard")
        self.assertFalse(args.active)
        self.assertEqual(args.compare, Path("previous.json"))

    def test_interactive_red_defaults(self) -> None:
        args = cli.build_parser().parse_args([])
        answers = iter(["1", "example.com", "", "direct", "", "n"])
        with patch("builtins.input", side_effect=lambda _="": next(answers)):
            cli._interactive(args)
        self.assertEqual(args.team, "red")
        self.assertEqual(args.profile, "deep")
        self.assertTrue(args.active)

    def test_interactive_purple_can_disable_active_checks(self) -> None:
        args = cli.build_parser().parse_args([])
        answers = iter(["3", "example.com", "", "direct", "n", "n"])
        with patch("builtins.input", side_effect=lambda _="": next(answers)):
            cli._interactive(args)
        self.assertEqual(args.team, "purple")
        self.assertFalse(args.active)

    def test_noninteractive_defaults_to_purple(self) -> None:
        args = cli.build_parser().parse_args(["example.com"])
        self.assertIsNone(args.team)

    def test_blue_noninteractive_cannot_enable_active_checks(self) -> None:
        with patch("scope_scanner.cli._exec_oniux", return_value=0) as execute:
            code = cli.main(["example.com", "--team", "blue", "--active", "--yes"])
        self.assertEqual(code, 0)
        self.assertFalse(execute.call_args.args[0].active)

    def test_red_and_purple_keep_complete_execution_plan(self) -> None:
        module = ScanModule("apt-simulation", "standard", None, False, lambda _: None)
        plan = [ExecutionPhase("test", (module,))]
        self.assertIs(filter_execution_plan(plan, "red"), plan)
        self.assertIs(filter_execution_plan(plan, "purple"), plan)

    def test_interactive_rejects_unknown_team_choice(self) -> None:
        args = cli.build_parser().parse_args([])
        answers = iter(["unknown", "2", "example.com", "", "direct", "", "n"])
        with patch("builtins.input", side_effect=lambda _="": next(answers)):
            cli._interactive(args)
        self.assertEqual(args.team, "blue")

    def test_preselected_team_is_not_prompted_again(self) -> None:
        args = cli.build_parser().parse_args(["--team", "blue"])
        answers = iter(["example.com", "", "direct", "", "n"])
        with patch("builtins.input", side_effect=lambda _="": next(answers)):
            cli._interactive(args)
        self.assertEqual(args.team, "blue")
        self.assertEqual(args.target, "example.com")


if __name__ == "__main__":
    unittest.main()
