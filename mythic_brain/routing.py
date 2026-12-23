"""OpenMythos-backed intent router used by the MYTHIC control plane."""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from mythic_paths import private_data_root
from typing import Any

import torch
from open_mythos.main import MythosConfig, OpenMythos  # type: ignore[import-untyped]

from .training_data import LABELS

PAD_ID = 258
BOS_ID = 256
VOCAB_SIZE = 259
MODEL_NAME = "OpenMythos-RDT-MYTHIC-Router"
MAX_INPUT_BYTES = 160


def model_root() -> Path:
    base = private_data_root()
    return Path(base) / "models" / "openmythos-router"


def checkpoint_path() -> Path:
    return model_root() / "active.pt"


def metadata_path() -> Path:
    return model_root() / "metadata.json"


def encode_prompt(text: str, max_bytes: int = MAX_INPUT_BYTES) -> list[int]:
    payload = list(text.encode("utf-8", errors="replace"))[: max_bytes - 1]
    return [BOS_ID, *payload]


def make_config(raw: dict[str, Any]) -> MythosConfig:
    return MythosConfig(**raw)


class OpenMythosRouter(torch.nn.Module):
    """A small OpenMythos backbone with a supervised MYTHIC routing head."""

    def __init__(self, config: MythosConfig, labels: tuple[str, ...] = LABELS) -> None:
        super().__init__()
        self.config = config
        self.labels = labels
        self.backbone = OpenMythos(config)
        self.classifier = torch.nn.Linear(config.dim, len(labels))

    def forward(self, input_ids: torch.Tensor) -> torch.Tensor:
        backbone = self.backbone
        sequence_length = input_ids.shape[1]
        x = backbone.embed(input_ids)
        freqs = backbone.freqs_cis[:sequence_length]
        mask = (
            backbone._causal_mask(sequence_length, x.device, x.dtype)
            if sequence_length > 1
            else None
        )
        for layer in backbone.prelude:
            x = layer(x, freqs, mask)
        encoded_input = x
        x = backbone.recurrent(
            x,
            encoded_input,
            freqs,
            mask,
            n_loops=self.config.max_loop_iters,
            kv_cache=None,
        )
        for layer in backbone.coda:
            x = layer(x, freqs, mask)
        x = backbone.norm(x)
        valid = input_ids.ne(PAD_ID).unsqueeze(-1)
        pooled = (x * valid).sum(dim=1) / valid.sum(dim=1).clamp_min(1)
        return torch.as_tensor(self.classifier(pooled))


@dataclass(frozen=True)
class RoutePrediction:
    route: str
    confidence: float
    probabilities: dict[str, float]
    model: str
    checkpoint: str
    needs_human_review: bool

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def collate_texts(texts: list[str], device: torch.device) -> torch.Tensor:
    rows = [encode_prompt(text) for text in texts]
    width = max(len(row) for row in rows)
    batch = [row + [PAD_ID] * (width - len(row)) for row in rows]
    return torch.tensor(batch, dtype=torch.long, device=device)


def load_router(
    path: Path | None = None, device: str | None = None
) -> tuple[OpenMythosRouter, dict[str, Any], torch.device]:
    selected_path = path or checkpoint_path()
    if not selected_path.is_file():
        raise FileNotFoundError(
            f"OpenMythos router checkpoint not found: {selected_path}. "
            "Train it with `python mythic.py brain train`."
        )
    selected_device = torch.device(
        device or ("cuda" if torch.cuda.is_available() else "cpu")
    )
    checkpoint = torch.load(selected_path, map_location="cpu", weights_only=True)
    config = make_config(checkpoint["config"])
    labels = tuple(checkpoint["labels"])
    if labels != LABELS:
        raise RuntimeError(
            "OpenMythos routing checkpoint uses an obsolete intent taxonomy; "
            "retrain it with `py -3.12 mythic.py brain train` before routing"
        )
    model = OpenMythosRouter(config, labels)
    model.load_state_dict(checkpoint["state_dict"], strict=True)
    model.to(selected_device)
    model.eval()
    metadata = {
        "model": MODEL_NAME,
        "created_at": checkpoint.get("created_at"),
        "labels": list(labels),
        "metrics": checkpoint.get("metrics", {}),
        "parameters": sum(parameter.numel() for parameter in model.parameters()),
        "checkpoint": str(selected_path),
        "device": str(selected_device),
        "scope": "local source review and explicitly authorized non-destructive single-host lab triage; never authorizes an action",
    }
    return model, metadata, selected_device


def classify(text: str, path: Path | None = None) -> RoutePrediction:
    if not text.strip():
        raise ValueError("request must not be empty")
    model, metadata, device = load_router(path)
    tokens = collate_texts([text], device)
    with torch.inference_mode():
        logits = model(tokens)
        probabilities = torch.softmax(logits.float(), dim=-1)[0]
    best_index = int(probabilities.argmax().item())
    confidence = float(probabilities[best_index].item())
    scores = {
        label: float(probabilities[index].item())
        for index, label in enumerate(model.labels)
    }
    return RoutePrediction(
        route=model.labels[best_index],
        confidence=confidence,
        probabilities=scores,
        model=MODEL_NAME,
        checkpoint=metadata["checkpoint"],
        needs_human_review=True,
    )


def write_metadata(
    metrics: dict[str, Any], config: MythosConfig, model: OpenMythosRouter
) -> None:
    destination = model_root()
    destination.mkdir(parents=True, exist_ok=True)
    payload = {
        "model": MODEL_NAME,
        "version": "0.2.0",
        "created_at": datetime.now(UTC).isoformat(),
        "architecture": "OpenMythos recurrent-depth transformer + supervised routing head",
        "config": asdict(config),
        "labels": list(LABELS),
        "metrics": {key: value for key, value in metrics.items() if key != "history"},
        "parameters": sum(parameter.numel() for parameter in model.parameters()),
        "training_scope": "curated synthetic examples for local source review, authorized non-destructive single-host lab triage, and out-of-scope intent classification",
        "limitations": [
            "This is a narrow supervised intent classifier, not a general-purpose language model.",
            "Natural-language analysis is performed by the separately identified local inference backend.",
            "A predicted route never grants permission or starts an action.",
            "The authorized_lab_task label is triage metadata only; private target validation and explicit human authorization remain mandatory.",
            "The synthetic corpus is small and does not establish general-purpose intent understanding or real-world authorization.",
            "Human review is required for every model output, regardless of router confidence.",
        ],
    }
    temporary = metadata_path().with_suffix(".json.tmp")
    temporary.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    os.replace(temporary, metadata_path())
