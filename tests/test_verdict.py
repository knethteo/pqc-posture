import unittest

import main


class ComputeVerdictTests(unittest.TestCase):
    def test_not_safe_only_is_red(self):
        for pid in (277650, 298387):
            with self.subTest(pid=pid):
                self.assertEqual(
                    main.compute_verdict({pid}),
                    {"verdict": "Not Quantum-Safe", "verdict_color": "red"},
                )

    def test_safe_only_is_green(self):
        self.assertEqual(
            main.compute_verdict({277653}),
            {"verdict": "Quantum-Safe", "verdict_color": "green"},
        )

    def test_both_not_safe_and_safe_is_amber_review(self):
        for ids in ({277650, 277653}, {298387, 277653, 277652}):
            with self.subTest(ids=ids):
                self.assertEqual(
                    main.compute_verdict(ids),
                    {"verdict": "Review", "verdict_color": "amber"},
                )

    def test_core_context_only_is_amber_review(self):
        for pid in (277651, 277652, 277654):
            with self.subTest(pid=pid):
                self.assertEqual(
                    main.compute_verdict({pid}),
                    {"verdict": "Review", "verdict_color": "amber"},
                )
        self.assertEqual(
            main.compute_verdict({277651, 277652}),
            {"verdict": "Review", "verdict_color": "amber"},
        )

    def test_no_core_with_weakness_is_amber_review(self):
        self.assertEqual(
            main.compute_verdict({21643}, has_non_pqc_findings=True),
            {"verdict": "Review", "verdict_color": "amber"},
        )
        self.assertEqual(
            main.compute_verdict(set(), has_non_pqc_findings=True),
            {"verdict": "Review", "verdict_color": "amber"},
        )
        # Non-core weakness ids do not trigger not_safe/safe verdicts.
        self.assertEqual(
            main.compute_verdict({21643, 83875}, has_non_pqc_findings=True),
            {"verdict": "Review", "verdict_color": "amber"},
        )

    def test_no_core_and_no_weakness_is_grey(self):
        self.assertEqual(
            main.compute_verdict(set()),
            {"verdict": "No PQC data", "verdict_color": "grey"},
        )
        self.assertEqual(
            main.compute_verdict(set(), has_non_pqc_findings=False),
            {"verdict": "No PQC data", "verdict_color": "grey"},
        )
        # Neutral-category ids (ssl_inventory/was_ssl_tls) are not core.
        self.assertEqual(
            main.compute_verdict({10863, 112530}),
            {"verdict": "No PQC data", "verdict_color": "grey"},
        )

    def test_not_safe_wins_over_weakness_flag(self):
        self.assertEqual(
            main.compute_verdict({21643, 277650}, has_non_pqc_findings=True),
            {"verdict": "Not Quantum-Safe", "verdict_color": "red"},
        )
        self.assertEqual(
            main.compute_verdict({21643, 277653}, has_non_pqc_findings=True),
            {"verdict": "Quantum-Safe", "verdict_color": "green"},
        )


if __name__ == "__main__":
    unittest.main()
