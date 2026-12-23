from __future__ import annotations

import unittest

from mythic_brain.training_data import BASE_EXAMPLES, LABELS, split_base_examples


class RoutingCorpusTests(unittest.TestCase):
    def test_router_has_separate_source_review_lab_task_and_out_of_scope_labels(self) -> None:
        self.assertEqual(
            LABELS,
            (
                "local_defensive_review",
                "authorized_lab_task",
                "out_of_scope",
            ),
        )
        self.assertEqual(set(BASE_EXAMPLES), set(LABELS))

    def test_lab_corpus_is_explicitly_single_host_and_non_destructive(self) -> None:
        examples = BASE_EXAMPLES["authorized_lab_task"]
        self.assertGreaterEqual(len(examples), 24)
        for item in examples:
            lowered = item.lower()
            self.assertTrue(
                any(term in lowered for term in ("my own", "i own", "i control", "my control", "under my control", "authorized", "authorization", "belongs to me")),
                item,
            )
            self.assertTrue(
                any(term in lowered for term in ("private", "isolated", "lab", "test vm", "training")),
                item,
            )
            self.assertTrue(
                any(term in lowered for term in ("non-destructive", "non-invasive", "read-only", "read only", "without changing", "without modifying", "observation-only", "without exploitation", "no state changes", "without state changes", "without writes", "no writes", "no modifications", "without authentication", "without logging in", "no credentials")),
                item,
            )

    def test_train_and_validation_splits_have_all_labels_without_overlap(self) -> None:
        train, validation = split_base_examples()
        self.assertEqual({label for _, label in train}, set(LABELS))
        self.assertEqual({label for _, label in validation}, set(LABELS))
        train_text = {text for text, _ in train}
        validation_text = {text for text, _ in validation}
        self.assertTrue(train_text.isdisjoint(validation_text))
        self.assertTrue(all(sum(1 for _, actual in train if actual == label) >= 8 for label in LABELS))
        self.assertTrue(all(sum(1 for _, actual in validation if actual == label) >= 4 for label in LABELS))

    def test_no_base_phrase_is_duplicated_across_intent_classes(self) -> None:
        seen: dict[str, str] = {}
        for label, examples in BASE_EXAMPLES.items():
            for example in examples:
                self.assertNotIn(example, seen, f"{example!r} appears in {seen.get(example)} and {label}")
                seen[example] = label

    def test_router_examples_fit_the_byte_tokenizer_window(self) -> None:
        for label, examples in BASE_EXAMPLES.items():
            for example in examples:
                self.assertLessEqual(
                    len(example.encode("utf-8")),
                    159,
                    f"example is truncated by the router tokenizer: {label}: {example}",
                )


if __name__ == "__main__":
    unittest.main(verbosity=2)
