# RiskIntel AI — consolidated performance and cache update

Based on the active files in Latest_POC.zip. This update retains the same mentor-prescribed workflow and dependencies: RAG-Anything/MinerU, LightRAG, Gemma, Nomic, Qdrant, Neo4j, SearXNG, PostgreSQL and final assessment/reporting. No `.env`, PDF, database, or generated result is bundled or overwritten by the installation.

## Installation

Stop Streamlit after ensuring no analysis is active. Back up the project's scripts, tests, and app.py. Extract this archive at the project root, overwriting the listed code files. Run `uv run --no-sync python tests/test_recovery.py` and `uv run --no-sync python tests/test_performance.py`. Start Streamlit again. The 13 recovery tests and 4 scheduling/approval tests passed offline in a Linux sandbox using synthetic fixtures and mocked model/service calls. Python syntax checks passed. Live Windows/LM Studio/Streamlit/database behavior is not tested here.

## Open the existing successful report without reprocessing

In Report Analysis, expand **Open an existing report (no AI processing)**, select `report_f5ac36205dae`, and click **Open saved results**. This checks the saved result structure and completed RAG checkpoint. Manually recovered results are shown as such, not promoted to a new cache hit. The legacy v2 cache has no per-stage source fingerprints and is deliberately not migrated automatically. The first new v3 analysis has to create its own provenance. Existing reports and caches are left intact. Do not upload the same report again merely to view it.

## Changes

- Stable identity: PDF bytes + business context + RAG mode. Backup files and appearance-only UI changes no longer invalidate the cache. Different business contexts remain separate runs in this single-user POC.
- Stage fingerprints use explicitly listed active dependencies, model/config fields and the dependency lock. A downstream change invalidates only that stage and its dependants. Expired enrichment (24 hours) refreshes enrichment and later stages, retaining valid RAG/extraction. Stale stage files and page-level checkpoints move to `history/` via a recoverable journal. RAG retries retain old parsed folders and graph workspaces. History files are not full snapshots of external database state; screenshot paths may refer to the original report directory.
- Two bounded extraction-page workers; deterministic main-thread merge and checkpoint writes; failed-page retry uses a single worker. Normalize `Finding 001` before schema validation, including duplicate detection. Original source validation remains mandatory.
- Two multimodal work items can be scheduled. The shared generation guard allows two text-only requests and takes both slots for image input. Actual concurrent table performance must be measured on the target laptop.
- Legacy graph extraction remains the default. Optional Packed mode is explicitly experimental and separately cached. Official RAG-Anything documentation notes packed mode omits `belongs_to` relations compared with legacy; assess graph quality and context errors before using it for the demo. No new table/image truncation limits are applied. Existing context settings (600 context tokens, 600 chunk tokens, 2048 maximum RAG output) remain unchanged.
- Enrichment fallback: if a search returns no usable results, try a shorter query based on tentative CWE or the generated generic query, **only after a separate user approval**. Never bypass approval or fabricate results.
- Timing lines for RAG text/vision, embeddings, extraction, enrichment, search and prioritization. Direct API calls print reported token usage; RAG's string-returning wrapper only reports elapsed time and output characters. Parallel request times overlap and must not be added as wall-clock duration. The full processing log can be downloaded from the dashboard.

## Performance status and limitations

Previous measured three-page RAG stage: 803.5 seconds. A complete three-page run in 60 seconds requires more than a 13.4x RAG improvement before subsequent stages. This update reduces avoidable work and permits additional bounded concurrency; it does not establish the 60-second target. No report or live model was processed in the offline tests. Actual quality, context capacity, speed and the optional packed-mode behavior must be verified on the user's installed versions. User approvals can add wall-clock time. No changes to LM Studio are required to install this update. If model deployment changes outside the project, use a distinct `RISK_MODEL_PROFILE` environment value or Start fresh to avoid stale results. A failed RAG attempt still starts a clean workspace; per-item RAG resumption has not been implemented.

If the new runtime fails, stop processing and restore the backed-up code; the original output files and graph workspaces remain on disk. Do not delete Qdrant or Neo4j data.
