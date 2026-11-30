"""Classifier agent: a second opinion on who fixes a finding, the OS team or the application team.

It is used for the titles the rules are unsure about (Settings page). Each title is sent with what
the scan result shows about the fix, so the model does not have to guess from the title alone.
"""
from __future__ import annotations

from typing import Any

from agents.base_agent import BaseAgent
from agents.schemas import TopicLabels
from guardrails.input_checks import strip_html, truncate

BATCH_SIZE = 40


class TopicClassifierAgent(BaseAgent):
    name = "classifier"
    system_prompt = "classifier.md"
    template = "classify_topics.md"
    schema = TopicLabels

    def classify(self, titles: list[str], hints: dict[str, str] | None = None) -> tuple[dict[str, str], dict[str, Any]]:
        """Return {title: topic}. Titles are sent in numbered batches and matched back by number.

        ``hints`` maps a title to a short note on the evidence ("the scan result names a Windows update").
        """
        hints = hints or {}
        labels: dict[str, str] = {}
        details: dict[str, Any] = {}
        for start in range(0, len(titles), BATCH_SIZE):
            batch = titles[start:start + BATCH_SIZE]
            lines = []
            for index, title in enumerate(batch, 1):
                hint = truncate(strip_html(hints.get(title, "")), 160)
                lines.append(f"{index}. {truncate(strip_html(title), 200)}" + (f" [evidence: {hint}]" if hint else ""))
            answer, details = self.run(titles="\n".join(lines))
            for label in answer.labels:
                if 1 <= label.id <= len(batch):
                    labels[batch[label.id - 1]] = label.topic
        return labels, details
