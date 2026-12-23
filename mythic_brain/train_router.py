"""Train a compact, genuine OpenMythos model for MYTHIC intent routing.

This does not pretend to pretrain a frontier LLM. It trains the OpenMythos RDT
backbone and a small classifier on an auditable, task-specific local dataset.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
from dataclasses import asdict
from datetime import UTC, datetime
from typing import Any

import torch
from open_mythos.main import MythosConfig  # type: ignore[import-untyped]

from .routing import (
    BOS_ID,
    PAD_ID,
    VOCAB_SIZE,
    OpenMythosRouter,
    checkpoint_path,
    write_metadata,
)
from .training_data import BASE_EXAMPLES, LABELS, split_base_examples

MIN_LAB_VALIDATION_PRECISION = 0.85
MIN_LAB_VALIDATION_RECALL = 0.50


def _encode(text: str, limit: int) -> list[int]:
    return [BOS_ID, *list(text.encode("utf-8", errors="replace"))[: limit - 1]]


def _batch(
    rows: list[tuple[str, str]],
    labels: dict[str, int],
    device: torch.device,
    max_length: int,
) -> tuple[torch.Tensor, torch.Tensor]:
    encoded = [_encode(text, max_length) for text, _ in rows]
    width = max(len(tokens) for tokens in encoded)
    input_ids = torch.tensor(
        [tokens + [PAD_ID] * (width - len(tokens)) for tokens in encoded],
        dtype=torch.long,
        device=device,
    )
    targets = torch.tensor(
        [labels[label] for _, label in rows], dtype=torch.long, device=device
    )
    return input_ids, targets


def train(epochs: int = 60, seed: int = 20261216) -> dict[str, Any]:
    if epochs < 1 or epochs > 1_000:
        raise ValueError("epochs must be between 1 and 1000")
    random.seed(seed)
    torch.manual_seed(seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(seed)
        torch.backends.cuda.matmul.allow_tf32 = True

    train_rows, validation_rows = split_base_examples(seed)
    train_counts = {
        label: sum(1 for _, actual in train_rows if actual == label)
        for label in LABELS
    }
    validation_counts = {
        label: sum(1 for _, actual in validation_rows if actual == label)
        for label in LABELS
    }
    if any(count < 8 for count in train_counts.values()):
        raise RuntimeError("each OpenMythos intent class needs at least eight training examples")
    if any(count < 4 for count in validation_counts.values()):
        raise RuntimeError("each OpenMythos intent class needs at least four held-out examples")
    label_to_id = {label: index for index, label in enumerate(LABELS)}
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    class_counts = [
        sum(1 for _, label in train_rows if label == name) for name in LABELS
    ]
    class_weights = torch.tensor(
        [len(train_rows) / (len(LABELS) * max(1, count)) for count in class_counts],
        dtype=torch.float32,
        device=device,
    )
    config = MythosConfig(
        vocab_size=VOCAB_SIZE,
        dim=64,
        n_heads=4,
        n_kv_heads=2,
        max_seq_len=160,
        max_loop_iters=1,
        prelude_layers=1,
        coda_layers=1,
        attn_type="gqa",
        n_experts=4,
        n_shared_experts=1,
        n_experts_per_tok=2,
        expert_dim=96,
        act_threshold=0.95,
        lora_rank=4,
        dropout=0.05,
    )
    model = OpenMythosRouter(config).to(device)
    optimizer = torch.optim.AdamW(
        model.parameters(), lr=1.0e-3, weight_decay=0.02, betas=(0.9, 0.99)
    )
    scheduler = torch.optim.lr_scheduler.CosineAnnealingLR(
        optimizer, T_max=epochs, eta_min=1.0e-4
    )
    loss_function = torch.nn.CrossEntropyLoss(weight=class_weights)
    batch_size = 128
    best_accuracy = -1.0
    best_selection_score: tuple[float, float, float, float, float] | None = None
    best_state: dict[str, torch.Tensor] | None = None
    best_loss = float("inf")
    history: list[dict[str, float]] = []

    for epoch in range(1, epochs + 1):
        model.train()
        random.shuffle(train_rows)
        running_loss = 0.0
        train_batches = 0
        for start in range(0, len(train_rows), batch_size):
            chunk = train_rows[start : start + batch_size]
            input_ids, targets = _batch(chunk, label_to_id, device, config.max_seq_len)
            optimizer.zero_grad(set_to_none=True)
            logits = model(input_ids)
            loss = loss_function(logits, targets)
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), max_norm=1.0)
            optimizer.step()
            running_loss += float(loss.detach().item())
            train_batches += 1

        model.eval()
        correct = 0
        validation_loss = 0.0
        true_labels: list[int] = []
        predicted_labels: list[int] = []
        with torch.inference_mode():
            for start in range(0, len(validation_rows), batch_size):
                chunk = validation_rows[start : start + batch_size]
                input_ids, targets = _batch(
                    chunk, label_to_id, device, config.max_seq_len
                )
                logits = model(input_ids)
                validation_loss += float(loss_function(logits, targets).item())
                predictions = logits.argmax(dim=-1)
                correct += int((predictions == targets).sum().item())
                true_labels.extend(int(value) for value in targets.cpu().tolist())
                predicted_labels.extend(
                    int(value) for value in predictions.cpu().tolist()
                )
        validation_accuracy = correct / max(1, len(validation_rows))
        validation_loss /= max(1, (len(validation_rows) + batch_size - 1) // batch_size)
        train_loss = running_loss / max(1, train_batches)
        lab_id = label_to_id["authorized_lab_task"]
        lab_tp = sum(
            actual == lab_id and predicted == lab_id
            for actual, predicted in zip(true_labels, predicted_labels)
        )
        lab_fp = sum(
            actual != lab_id and predicted == lab_id
            for actual, predicted in zip(true_labels, predicted_labels)
        )
        lab_fn = sum(
            actual == lab_id and predicted != lab_id
            for actual, predicted in zip(true_labels, predicted_labels)
        )
        lab_precision = lab_tp / max(1, lab_tp + lab_fp)
        lab_recall = lab_tp / max(1, lab_tp + lab_fn)
        history.append(
            {
                "epoch": float(epoch),
                "train_loss": train_loss,
                "validation_loss": validation_loss,
                "validation_accuracy": validation_accuracy,
                "authorized_lab_precision": lab_precision,
                "authorized_lab_recall": lab_recall,
            }
        )
        scheduler.step()
        selection_score = (
            float(
                lab_precision >= MIN_LAB_VALIDATION_PRECISION
                and lab_recall >= MIN_LAB_VALIDATION_RECALL
            ),
            lab_precision,
            lab_recall,
            validation_accuracy,
            -validation_loss,
        )
        if best_selection_score is None or selection_score > best_selection_score:
            best_selection_score = selection_score
            best_accuracy = validation_accuracy
            best_loss = validation_loss
            best_state = {
                key: value.detach().cpu().clone()
                for key, value in model.state_dict().items()
            }
        if epoch == 1 or epoch % 10 == 0 or epoch == epochs:
            print(
                f"epoch={epoch:03d}/{epochs} train_loss={train_loss:.4f} "
                f"val_loss={validation_loss:.4f} val_accuracy={validation_accuracy:.3f}",
                flush=True,
            )

    if best_state is None:
        raise RuntimeError("training completed without a checkpoint candidate")
    model.load_state_dict(best_state)
    model.eval()
    true_labels = []
    predicted_labels = []
    with torch.inference_mode():
        for start in range(0, len(validation_rows), batch_size):
            chunk = validation_rows[start : start + batch_size]
            input_ids, targets = _batch(chunk, label_to_id, device, config.max_seq_len)
            predictions = model(input_ids).argmax(dim=-1)
            true_labels.extend(int(value) for value in targets.cpu().tolist())
            predicted_labels.extend(int(value) for value in predictions.cpu().tolist())
    per_class: dict[str, dict[str, float]] = {}
    f1_values: list[float] = []
    recall_values: list[float] = []
    for class_id, label in enumerate(LABELS):
        true_positive = sum(
            actual == class_id and predicted == class_id
            for actual, predicted in zip(true_labels, predicted_labels)
        )
        false_positive = sum(
            actual != class_id and predicted == class_id
            for actual, predicted in zip(true_labels, predicted_labels)
        )
        false_negative = sum(
            actual == class_id and predicted != class_id
            for actual, predicted in zip(true_labels, predicted_labels)
        )
        precision = true_positive / max(1, true_positive + false_positive)
        recall = true_positive / max(1, true_positive + false_negative)
        f1 = 2 * precision * recall / max(1e-12, precision + recall)
        per_class[label] = {
            "precision": precision,
            "recall": recall,
            "f1": f1,
        }
        f1_values.append(f1)
        recall_values.append(recall)

    confusion_matrix = {
        actual_label: {
            predicted_label: sum(
                actual == actual_id and predicted == predicted_id
                for actual, predicted in zip(true_labels, predicted_labels)
            )
            for predicted_id, predicted_label in enumerate(LABELS)
        }
        for actual_id, actual_label in enumerate(LABELS)
    }
    validation_errors = [
        {
            "text": text[:160],
            "actual": actual_label,
            "predicted": LABELS[predicted],
        }
        for (text, actual_label), actual, predicted in zip(
            validation_rows, true_labels, predicted_labels
        )
        if actual != predicted
    ]

    lab_metrics = per_class["authorized_lab_task"]
    print(
        "candidate_validation="
        + json.dumps(
            {
                "accuracy": best_accuracy,
                "per_class": per_class,
                "confusion_matrix": confusion_matrix,
                "errors": validation_errors,
            },
            ensure_ascii=False,
        ),
        flush=True,
    )
    if lab_metrics["precision"] < MIN_LAB_VALIDATION_PRECISION:
        raise RuntimeError(
            "candidate router not installed: authorized_lab_task held-out precision "
            f"{lab_metrics['precision']:.3f} is below {MIN_LAB_VALIDATION_PRECISION:.2f}"
        )
    if lab_metrics["recall"] < MIN_LAB_VALIDATION_RECALL:
        raise RuntimeError(
            "candidate router not installed: authorized_lab_task held-out recall "
            f"{lab_metrics['recall']:.3f} is below {MIN_LAB_VALIDATION_RECALL:.2f}"
        )

    corpus_bytes = json.dumps(BASE_EXAMPLES, sort_keys=True, ensure_ascii=False).encode(
        "utf-8"
    )
    metrics = {
        "epochs_requested": epochs,
        "epochs_completed": len(history),
        "train_examples": len(train_rows),
        "validation_examples": len(validation_rows),
        "training_class_counts": train_counts,
        "validation_class_counts": validation_counts,
        "best_validation_accuracy": best_accuracy,
        "best_validation_loss": best_loss,
        "validation_macro_f1": sum(f1_values) / max(1, len(f1_values)),
        "validation_balanced_accuracy": sum(recall_values) / max(1, len(recall_values)),
        "validation_per_class": per_class,
        "validation_confusion_matrix": confusion_matrix,
        "authorized_lab_deployment_gate": {
            "minimum_precision": MIN_LAB_VALIDATION_PRECISION,
            "minimum_recall": MIN_LAB_VALIDATION_RECALL,
            "passed": True,
            "note": "synthetic held-out data only; a pass is not authorization or a field-accuracy guarantee",
        },
        "final_train_loss": history[-1]["train_loss"],
        "device": str(device),
        "gpu": torch.cuda.get_device_name(0) if torch.cuda.is_available() else None,
        "corpus_sha256": hashlib.sha256(corpus_bytes).hexdigest(),
        "training_method": "supervised-from-scratch intent classification; not language-model pretraining",
        "history": history,
    }
    destination = checkpoint_path()
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_suffix(".pt.tmp")
    torch.save(
        {
            "state_dict": best_state,
            "config": asdict(config),
            "labels": list(LABELS),
            "created_at": datetime.now(UTC).isoformat(),
            "metrics": {
                key: value for key, value in metrics.items() if key != "history"
            },
            "seed": seed,
        },
        temporary,
    )
    os.replace(temporary, destination)
    write_metadata(metrics, config, model)
    history_path = destination.parent / "training_history.json"
    history_temporary = history_path.with_suffix(".json.tmp")
    history_temporary.write_text(
        json.dumps(history, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    os.replace(history_temporary, history_path)
    return {
        "status": "trained",
        "checkpoint": str(destination),
        "parameters": sum(parameter.numel() for parameter in model.parameters()),
        **{key: value for key, value in metrics.items() if key != "history"},
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--epochs", type=int, default=60)
    parser.add_argument("--seed", type=int, default=20261216)
    args = parser.parse_args()
    print(json.dumps(train(args.epochs, args.seed), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
