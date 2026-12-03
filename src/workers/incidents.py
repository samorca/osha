from __future__ import annotations

from collections.abc import Mapping

from src.api.services.incidents import IncidentRecord, IncidentRepository
from src.core.time import parse_timestamp
from src.memory.schema import IncidentMemory, VerificationStatus
from src.memory.store import MemoryQuery, MemoryStore


async def publish_incident_memories(
    store: MemoryStore,
    repository: IncidentRepository,
) -> dict[str, int | str]:
    published = 0
    with store.batch():
        for memory in store.query(MemoryQuery(memory_types=("incident",))):
            if not isinstance(memory, IncidentMemory):
                raise TypeError("Incident memory query returned a different memory type.")
            if memory.attributes.get("api_incident_id") == memory.incident_id:
                continue
            if not memory.title:
                raise ValueError("Detected incident memory is missing its title.")

            incident_attributes = memory.attributes.get("incident_attributes", {})
            if not isinstance(incident_attributes, Mapping):
                raise ValueError("Detected incident attributes must be a mapping.")
            providers = incident_attributes.get("providers", [])
            if not isinstance(providers, list) or not all(isinstance(item, str) for item in providers):
                raise ValueError("Detected incident providers must be a list of strings.")
            record = IncidentRecord(
                incident_id=memory.incident_id,
                title=memory.title,
                summary=memory.explanation_summary,
                severity=memory.severity,
                status="open" if memory.incident_status == "candidate" else memory.incident_status,
                service=memory.affected_services[0] if len(memory.affected_services) == 1 else None,
                environment=memory.environment_id,
                signals=(),
                attributes={
                    "source": ", ".join(providers) if providers else "intelligence",
                    "qualification": (
                        "verified_detector_incident"
                        if memory.verification_status == VerificationStatus.VERIFIED.value
                        else "unconfirmed_detector_candidate"
                    ),
                    "verification_status": memory.verification_status,
                    "anomaly_ids": list(memory.anomaly_ids),
                    "correlation_group_ids": list(memory.correlation_group_ids),
                    "resource_ids": list(memory.affected_resource_ids),
                    "affected_services": list(memory.affected_services),
                    "model": incident_attributes.get("model"),
                    "live_model_alert": incident_attributes.get("live_model_alert", False),
                },
                created_at=parse_timestamp(memory.created_at),
                updated_at=parse_timestamp(memory.updated_at),
                created_by="osha-intelligence",
                idempotency_key=f"detector:{memory.incident_id}",
            )
            record.validate()
            stored = await repository.create(record)
            # SQL commits first; a failed memory flush can safely retry the same key.
            memory.attributes["api_incident_id"] = stored.incident_id
            store.put(memory)
            published += 1
    return {"status": "completed", "published_count": published}
