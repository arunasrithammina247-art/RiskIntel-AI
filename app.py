import os
import sys
import uuid
import subprocess
import threading
import sys
import uuid
import subprocess
import threading
import queue
import json
import html

from pathlib import Path
from scripts.pdf_cache import validate_cached_results, read_json, verify_stage

import streamlit as st
import pandas as pd
import altair as alt


ROOT = Path(__file__).resolve().parent


def render_html(body, unsafe_allow_html=False, **kwargs):

    if unsafe_allow_html:

        st.html(body)

    else:

        st.markdown(body, **kwargs)


# ==================================================
# PAGE CONFIGURATION
# ==================================================

st.set_page_config(
    page_title="RiskIntel AI",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)


# ==================================================
# DYNAMIC REPORT WORKSPACE
# ==================================================

if "active_output_dir" not in st.session_state:

    st.session_state.active_output_dir = str(
        Path(os.getenv(
            "RISK_OUTPUT_DIR",
            str(ROOT / "outputs")
        ))
    )

OUTPUTS = Path(
    st.session_state.active_output_dir
)


# ==================================================
# DESIGN SYSTEM
# ==================================================


# ==================================================
# DESIGN SYSTEM
# ==================================================

COLORS = {
    "Critical": "#FB7185",
    "High": "#FB923C",
    "Medium": "#FACC15",
    "Low": "#4ADE80",
    "Informational": "#60A5FA",
    "Unassessed": "#94A3B8"
}

LEVELS = list(COLORS.keys())


# ==================================================
# CUSTOM CSS
# ==================================================

render_html("""
<style>

.stApp {
    background-color: #080E1C;
}

.block-container {
    max-width: 1500px;
    padding-top: 2.5rem;
    padding-bottom: 3rem;
}

[data-testid="stSidebar"] {
    background: #0C1526;
    border-right: 1px solid #263449;
}

h1, h2, h3 {
    letter-spacing: -0.7px;
}

.hero {
    background: linear-gradient(
        115deg, #111D30, #103D46
    );
    border: 1px solid #294759;
    border-radius: 22px;
    padding: 34px;
    margin-bottom: 26px;
}

.hero-label {
    color: #5EEAD4;
    font-size: 12px;
    font-weight: 700;
    letter-spacing: 3px;
}

.hero-title {
    color: #F8FAFC;
    font-size: 46px;
    font-weight: 800;
    margin: 10px 0;
}

.hero-subtitle {
    color: #CBD5E1;
    font-size: 21px;
    font-weight: 500;
}

.hero-description {
    color: #94A3B8;
    font-size: 15px;
    line-height: 1.7;
    margin-top: 12px;
}

.hero-tag {
    display: inline-block;
    background: #134E4A;
    color: #5EEAD4;
    border-radius: 20px;
    padding: 7px 14px;
    font-size: 12px;
    margin-top: 18px;
}

.metric-card {
    background: #111D30;
    border: 1px solid #263449;
    border-radius: 16px;
    padding: 20px;
    min-height: 125px;
    margin-bottom: 10px;
}

.metric-label {
    color: #94A3B8;
    font-size: 13px;
    font-weight: 500;
}

.metric-value {
    font-size: 34px;
    font-weight: 750;
    margin: 7px 0;
}

.metric-description {
    color: #94A3B8;
    font-size: 11px;
}

.pipeline-card {
    background: #111D30;
    border: 1px solid #263449;
    border-radius: 14px;
    padding: 18px;
    min-height: 125px;
}

.pipeline-title {
    color: #E2E8F0;
    font-size: 15px;
    font-weight: 650;
}

.pipeline-description {
    color: #94A3B8;
    font-size: 12px;
    margin-top: 7px;
}

.pipeline-status {
    font-weight: 600;
    font-size: 13px;
    margin-top: 12px;
}

.priority-card {
    background: #111D30;
    border: 1px solid #263449;
    border-radius: 14px;
    padding: 20px;
    margin: 10px 0;
}

.priority-title {
    font-size: 17px;
    font-weight: 650;
    color: #E2E8F0;
}

.score-bar {
    background: #263449;
    height: 7px;
    border-radius: 20px;
    overflow: hidden;
    margin-top: 14px;
}

[data-testid="stFileUploaderDropzone"] {
    background: #111D30;
    border: 1px dashed #14B8A6;
    border-radius: 16px;
    padding: 25px;
}

[data-testid="stExpander"] {
    background: #111D30;
    border: 1px solid #263449;
    border-radius: 12px;
}

[data-testid="stDataFrame"] {
    border: 1px solid #263449;
    border-radius: 12px;
}

.stButton > button {
    border-radius: 10px;
    min-height: 43px;
    font-weight: 600;
}

.stDownloadButton > button {
    background-color: #111D30;
    border: 1px solid #14B8A6;
    border-radius: 10px;
    color: #5EEAD4;
    width: 100%;
}

[data-testid="stMetric"] {
    background: #111D30;
    padding: 16px;
    border-radius: 12px;
    border: 1px solid #263449;
}

[data-testid="stTextArea"] textarea {
    border-radius: 12px;
}

.footer {
    text-align: center;
    color: #94A3B8;
    font-size: 12px;
    padding: 25px;
}

</style>
""", unsafe_allow_html=True)


# ==================================================
# DATA LOADING
# ==================================================

def load_json(filename):

    path = OUTPUTS / filename

    if not path.exists():
        return {}

    try:

        data = json.loads(
            path.read_text(encoding="utf-8")
        )

        if isinstance(data, dict):
            return data

    except (OSError, ValueError):

        st.warning(
            f"{filename} is temporarily unavailable. "
            "Try refreshing the dashboard."
        )

    return {}


extraction = load_json(
    "vulnerabilities.json"
)

enrichment = load_json(
    "enriched_vulnerabilities.json"
)

progress = load_json(
    "enrichment_progress.json"
)

final_data = load_json(
    "final_priorities.json"
)


original_records = extraction.get(
    "vulnerabilities", []
)

enriched_records = enrichment.get(
    "vulnerabilities", []
)

progress_records = progress.get(
    "vulnerabilities", []
)

priorities = final_data.get(
    "priorities", []
)

failed_records = progress.get(
    "failed_records", []
)


# Avoid displaying priorities from a different run.

current_document_id = progress.get(
    "document_id"
)

if priorities and current_document_id is not None:

    if final_data.get(
        "document_id"
    ) != current_document_id:

        final_data = {}
        priorities = []


# Use partial enrichment records for progress display.

if progress and (
    progress.get("enriched_count", 0)
    != progress.get("total_vulnerabilities", 0)
    or failed_records
):

    enriched_records = progress_records


# Sort actual priority results.

priorities = sorted(
    priorities,
    key=lambda item: item.get("rank", 999999)
)

total_findings = len(original_records)

if not total_findings:
    total_findings = len(priorities)

enriched_count = len(enriched_records)

priority_count = len(priorities)


# ==================================================
# HELPERS
# ==================================================

def safe(value):

    if value is None:
        return "N/A"

    return html.escape(str(value))


def index_key(value):

    try:
        return str(int(value))

    except (TypeError, ValueError):
        return str(value)


def source_severity(score):

    # Conventional CVSS numeric bands for
    # a preliminary view only.

    if score is None:
        return "Unassessed"

    try:
        score = float(score)

    except (TypeError, ValueError):
        return "Unassessed"

    if score >= 9:
        return "Critical"

    if score >= 7:
        return "High"

    if score >= 4:
        return "Medium"

    if score > 0:
        return "Low"

    return "Informational"


def metric_card(
    label,
    value,
    color="#5EEAD4",
    description=""
):

    render_html(
        f"""
        <div class="metric-card">
            <div class="metric-label">
                {safe(label)}
            </div>
            <div class="metric-value"
                 style="color:{color};">
                {safe(value)}
            </div>
            <div class="metric-description">
                {safe(description)}
            </div>
        </div>
        """,
        unsafe_allow_html=True
    )


def pipeline_card(
    title,
    description,
    status,
    color
):

    render_html(
        f"""
        <div class="pipeline-card">
            <div class="pipeline-title">
                {safe(title)}
            </div>
            <div class="pipeline-description">
                {safe(description)}
            </div>
            <div class="pipeline-status"
                 style="color:{color};">
                {safe(status)}
            </div>
        </div>
        """,
        unsafe_allow_html=True
    )


original_map = {
    index_key(item.get("index_number")): item
    for item in original_records
}

enriched_map = {
    index_key(item.get("index_number")): item
    for item in enriched_records
}

priority_map = {
    index_key(item.get("index_number")): item
    for item in priorities
}


# ==================================================
# SIDEBAR NAVIGATION
# ==================================================

with st.sidebar:

    render_html("""
    <div style="padding:12px 0 22px 0;">

        <div style="
            color:#5EEAD4;
            font-size:30px;
            font-weight:800;
        ">
            🛡️ RiskIntel AI
        </div>

        <div style="
            color:#94A3B8;
            font-size:12px;
            letter-spacing:1px;
        ">
            SECURITY INTELLIGENCE PLATFORM
        </div>

    </div>
    """, unsafe_allow_html=True)

    st.divider()

    page = st.radio(
        "WORKSPACE",
        [
            "Executive Overview",
            "Report Analysis",
            "Vulnerability Explorer",
            "Remediation Priorities",
            "Reports"
        ]
    )

    st.divider()

    st.caption("DATA PROCESSING")

    st.write(
        "Extracted:",
        f"{total_findings}"
    )

    st.write(
        "Enriched:",
        f"{enriched_count}/{total_findings}"
    )

    st.write(
        "Prioritized:",
        f"{priority_count}/{total_findings}"
    )

    if st.button(
        "Refresh Results",
        use_container_width=True
    ):
        st.rerun()

    st.divider()

    with st.expander("Project Architecture"):

        st.write("RAG-Anything — PDF processing")
        st.write("Gemma 4 — AI analysis")
        st.write("Nomic — Embeddings")
        st.write("Qdrant — Vector storage")
        st.write("SearXNG — External research")
        st.write("PostgreSQL — Structured storage")

    st.caption(
        "Tech Bharat AI | Local POC"
    )


# ==================================================
# EXECUTIVE OVERVIEW
# ==================================================

if page == "Executive Overview":

    render_html("""
    <div class="hero">

        <div class="hero-label">
            AI-POWERED SECURITY INTELLIGENCE
        </div>

        <div class="hero-title">
            RiskIntel AI
        </div>

        <div class="hero-subtitle">
            Risk Prioritization & Configuration Advisor
        </div>

        <div class="hero-description">
            Transform complex vulnerability reports
            into clear, evidence-based remediation
            priorities. Understand your security risks,
            discover which issues need immediate
            attention, and make informed decisions.
        </div>

        <span class="hero-tag">
            Tech Bharat AI · Proof of Concept
        </span>

    </div>
    """, unsafe_allow_html=True)

    st.caption(
        "Current workspace: existing sample report"
    )

    # PROCESSING PIPELINE

    st.subheader("Analysis Pipeline")

    st.caption(
        "Follow the journey from security report "
        "to remediation priorities."
    )

    columns = st.columns(4)

    with columns[0]:

        pipeline_card(
            "01 · Extract",
            "Read and structure vulnerability findings",
            "Output available"
                if original_records
                else "Pending",
            "#4ADE80"
                if original_records
                else "#94A3B8"
        )

    with columns[1]:

        enrichment_complete = (
            total_findings > 0
            and enriched_count == total_findings
            and not failed_records
        )

        pipeline_card(
            "02 · Enrich",
            "Validate findings using external evidence",
            f"{enriched_count}/{total_findings} findings",
            "#4ADE80"
                if enrichment_complete
                else "#FACC15"
        )

    with columns[2]:

        pipeline_card(
            "03 · Prioritize",
            "Assess risk and calculate rankings",
            "Output available"
                if priorities
                else "Awaiting results",
            "#4ADE80"
                if priorities
                else "#94A3B8"
        )

    with columns[3]:

        pipeline_card(
            "04 · Report",
            "Generate actionable security reports",
            "Output available"
                if priorities
                else "Pending",
            "#4ADE80"
                if priorities
                else "#94A3B8"
        )

    if total_findings:

        percentage = min(
            enriched_count / total_findings,
            1.0
        )

        st.progress(percentage)

        st.caption(
            f"Enrichment progress: "
            f"{enriched_count} of "
            f"{total_findings} vulnerabilities"
        )

    if failed_records:

        st.warning(
            f"{len(failed_records)} enrichment "
            "attempts require review."
        )

    st.caption(
        "Progress reflects saved output files. "
        "Select Refresh Results to update."
    )

    st.divider()

    # RISK SUMMARY

    st.subheader("Executive Risk Overview")

    if priorities:

        risk_levels = [
            item.get(
                "priority_level",
                "Unassessed"
            )
            for item in priorities
        ]

        st.caption(
            "Final AI-assisted risk priorities."
        )

    else:

        risk_levels = [
            source_severity(
                item.get("cvss_score")
            )
            for item in original_records
        ]

        st.info(
            "Final prioritization is pending. "
            "The metrics below are preliminary "
            "CVSS-based classifications, "
            "not final AI risk scores."
        )

    counts = {
        level: risk_levels.count(level)
        for level in LEVELS
    }

    top = st.columns(3)

    with top[0]:

        metric_card(
            "Total Findings",
            total_findings,
            "#5EEAD4",
            "Identified security findings"
        )

    with top[1]:

        metric_card(
            "Critical",
            counts["Critical"],
            COLORS["Critical"],
            "Highest risk category"
        )

    with top[2]:

        metric_card(
            "High Risk",
            counts["High"],
            COLORS["High"],
            "Requires priority review"
        )

    bottom = st.columns(4)

    for column, level in zip(
        bottom,
        [
            "Medium",
            "Low",
            "Informational",
            "Unassessed"
        ]
    ):

        with column:

            metric_card(
                level,
                counts[level],
                COLORS[level]
            )

    st.divider()

    # RISK DISTRIBUTION CHART

    left, right = st.columns([1, 1.2])

    with left:

        st.subheader("Risk Distribution")

        if risk_levels:

            chart_data = pd.DataFrame({
                "Priority": LEVELS,
                "Count": [
                    counts[level]
                    for level in LEVELS
                ]
            })

            donut = alt.Chart(chart_data).mark_arc(
                innerRadius=65,
                outerRadius=110,
                cornerRadius=5
            ).encode(

                theta=alt.Theta(
                    "Count:Q"
                ),

                color=alt.Color(
                    "Priority:N",
                    scale=alt.Scale(
                        domain=LEVELS,
                        range=[
                            COLORS[level]
                            for level in LEVELS
                        ]
                    ),
                    legend=alt.Legend(
                        orient="bottom",
                        title=None
                    )
                ),

                tooltip=[
                    "Priority:N",
                    "Count:Q"
                ]

            ).properties(
                height=320
            )

            st.altair_chart(
                donut,
                use_container_width=True
            )

        else:

            st.info(
                "No vulnerability data available."
            )

    with right:

        st.subheader("Top Remediation Priorities")

        if not priorities:

            st.info(
                "The final ranking will appear "
                "after risk prioritization completes."
            )

        else:

            for item in priorities[:5]:

                level = item.get(
                    "priority_level",
                    "Unassessed"
                )

                color = COLORS.get(
                    level,
                    "#94A3B8"
                )

                score = item.get(
                    "normalized_score"
                )

                width = (
                    max(0, min(float(score), 100))
                    if score is not None
                    else 0
                )

                render_html(
                    f"""
                    <div class="priority-card">

                        <div style="
                            color:#94A3B8;
                            font-size:12px;
                        ">
                            RANK {safe(item['rank'])}
                        </div>

                        <div class="priority-title">
                            {safe(item['title'])}
                        </div>

                        <div style="
                            color:{color};
                            font-size:20px;
                            font-weight:700;
                            margin-top:9px;
                        ">
                            {safe(score)} / 100
                        </div>

                        <div style="color:{color};">
                            {safe(level)}
                        </div>

                        <div class="score-bar">
                            <div style="
                                background:{color};
                                width:{width}%;
                                height:7px;
                            "></div>
                        </div>

                    </div>
                    """,
                    unsafe_allow_html=True
                )


# ==================================================
# REPORT ANALYSIS
# ==================================================

elif page == "Report Analysis":

    st.title("Report Analysis")

    st.caption(
        "Upload a VAPT report and provide optional business context."
    )

    process = st.session_state.get("pipeline_process")

    running = (
        process is not None
        and process.poll() is None
    )

    with st.expander("Open an existing report (no AI processing)"):
        report_root = (ROOT / "outputs" / "reports").resolve()
        saved_reports = sorted(
            (p for p in report_root.glob("report_*")
             if p.is_dir() and p.resolve().parent == report_root
             and (p / "final_priorities.json").is_file()
             and (p / "final_priorities.pdf").is_file()),
            key=lambda p: (p / "final_priorities.json").stat().st_mtime,
            reverse=True
        )
        if saved_reports:
            selected = st.selectbox("Saved report", saved_reports,
                format_func=lambda p: p.name, disabled=running)
            if st.button("Open saved results", disabled=running):
                try:
                    if not validate_cached_results(selected):
                        raise ValueError("Saved result files do not pass integrity checks")
                    manifest = read_json(selected / "checkpoint.json")
                    if not verify_stage(selected, manifest, "rag"):
                        raise ValueError("Completed RAG checkpoint missing")
                    if manifest.get("status") == "completed":
                        if set(manifest.get("stages", {})) != {"rag", "extraction", "enrichment", "priority", "pdf"}:
                            raise ValueError("Incomplete final checkpoint")
                        for stage in manifest["stages"]:
                            verify_stage(selected, manifest, stage)
                    st.session_state.active_output_dir = str(selected)
                    st.session_state.results_loaded = True
                    st.session_state.saved_report_notice = (
                        "Saved report opened without processing. " +
                        ("Previously recovered outputs; not registered as a cache hit." if manifest.get("status") != "completed"
                         else "Previously completed results; external evidence may have aged.")
                    )
                    st.rerun()
                except (OSError, ValueError, KeyError, TypeError) as error:
                    st.error(f"Cannot open report: {error}")
        else:
            st.caption("No completed report folders found.")
        st.caption("Opening existing results does not refresh external evidence or change checkpoints.")
    if st.session_state.get("saved_report_notice"):
        st.info(st.session_state.saved_report_notice)

    uploaded_file = st.file_uploader(
        "Upload VAPT Report",
        type=["pdf", "json", "xlsx", "xls"],
        disabled=running
    )

    if uploaded_file is not None:
        st.success(f"Selected: {uploaded_file.name}")

    st.subheader("Business Context")

    business_context = st.text_area(
        "Describe your application",
        placeholder="Optional application and business details",
        height=150,
        disabled=running
    )

    provider = st.selectbox(
        "AI inference provider",
        ["local", "gemini"],
        format_func=lambda x: "Local Gemma 4" if x == "local"
            else "Gemini Flash Lite (Cloud)",
        disabled=running
    )

    cloud_approved = False

    if provider == "gemini":
        st.warning("Report data and business context will be sent to Gemini.")
        cloud_approved = st.checkbox(
            "I authorize cloud processing of this report",
            disabled=running
        )

    rag_mode = st.selectbox(
        "RAG graph processing mode", ["legacy", "packed"],
        format_func=lambda x: "Legacy (working configuration)" if x == "legacy" else "Packed (experimental benchmark)",
        disabled=running,
        help="Packed mode can reduce extraction calls but changes some graph relationships and may overflow context. Legacy is the validated baseline."
    )

    reuse_previous = st.checkbox(
        "Resume or reuse a previous analysis (keeps previous search decisions)",
        value=False,
        disabled=running,
        help="Leave unchecked for a new analysis and a new search approval. Reuse retains completed findings and prior external evidence."
    )
    fresh_run = not reuse_previous

    if st.button(
        "Analyze Vulnerabilities",
        type="primary",
        disabled=(
            uploaded_file is None or running
            or (provider == "gemini" and not cloud_approved)
        ),
        use_container_width=True
    ):

        upload_dir = (
            ROOT / "data" / "uploads" / uuid.uuid4().hex
        )

        upload_dir.mkdir(parents=True, exist_ok=False)

        pdf_path = upload_dir / Path(uploaded_file.name).name

        pdf_path.write_bytes(uploaded_file.getbuffer())

        st.session_state.pop("saved_report_notice", None)
        st.session_state.pipeline_logs = []
        st.session_state.pipeline_queue = queue.Queue()
        st.session_state.pending_query = None
        st.session_state.pending_batch = None
        st.session_state.pop("approved_query_selection", None)
        st.session_state.new_output_dir = None
        st.session_state.results_loaded = False
        st.session_state.pipeline_reader_finished = False

        process = subprocess.Popen(
            [
                sys.executable,
                "-u",
                str(ROOT / "scripts" / "run_pipeline.py"),
                "--pdf",
                str(pdf_path),
                "--business-context",
                business_context.strip(),
                "--rag-mode", rag_mode
            ] + (["--fresh"] if fresh_run else []),
            cwd=str(ROOT),
            env={
                **os.environ,
                "LLM_PROVIDER": provider,
                "GEMINI_MODEL": "gemini-3.5-flash-lite",
                "SEARXNG_TIMEOUT": "15",
                "RISK_BATCH_APPROVAL": "1"
            },
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1
        )

        st.session_state.pipeline_process = process

        def read_pipeline_output(proc, output_queue):

            try:
                for line in iter(proc.stdout.readline, ""):
                    output_queue.put(line.rstrip())
            finally:
                proc.stdout.close()
                output_queue.put(None)

        threading.Thread(
            target=read_pipeline_output,
            args=(
                process,
                st.session_state.pipeline_queue
            ),
            daemon=True
        ).start()

        st.rerun()

    process = st.session_state.get("pipeline_process")

    if process is not None:

        output_queue = st.session_state.pipeline_queue

        while True:

            try:
                line = output_queue.get_nowait()

            except queue.Empty:
                break

            if line is None:
                st.session_state.pipeline_reader_finished = True
                break

            st.session_state.pipeline_logs.append(line)

            if line.startswith("BATCH_APPROVAL_REQUIRED="):
                try:
                    queries = json.loads(line.split("=", 1)[1])
                    if isinstance(queries, list) and all(
                        isinstance(q, str) for q in queries
                    ):
                        st.session_state.pending_batch = queries
                except ValueError:
                    st.warning("Invalid batch approval request.")

            elif line.startswith("SEARCH_APPROVAL_REQUIRED="):

                try:
                    query = json.loads(line.split("=", 1)[1])

                    if isinstance(query, str) and query.strip():
                        st.session_state.pending_query = query

                except ValueError:
                    st.warning("Invalid approval request.")

            elif line.startswith("PIPELINE_OUTPUT_DIR="):

                st.session_state.new_output_dir = (
                    line.split("=", 1)[1].strip()
                )

        st.subheader("Processing Logs")

        st.code(
            "\n".join(st.session_state.pipeline_logs[-50:])
            or "Waiting for backend output...",
            language="text"
        )

        st.download_button(
            "Download full processing log",
            data="\n".join(st.session_state.pipeline_logs),
            file_name="processing_log.txt", mime="text/plain",
            help="Contains local report diagnostics; do not share confidential details."
        )

        pending_batch = st.session_state.get("pending_batch")

        if pending_batch and process.poll() is None:
            st.warning("External search approval")
            st.caption("Select only queries safe to send externally. Unselected queries will not be searched. Every finding will still be assessed.")

            selected = st.multiselect(
                "Select approved search queries",
                options=list(range(len(pending_batch))),
                format_func=lambda i: f"{i+1}. {pending_batch[i]}",
                default=[],
                key="approved_query_selection"
            )

            left, right = st.columns(2)
            submit = left.button("Continue with selected queries", type="primary")
            skip = right.button("Continue without internet search")

            if submit or skip:
                try:
                    answer = "none" if skip else (",".join(str(i+1) for i in selected) or "none")
                    process.stdin.write(answer + "\n")
                    process.stdin.flush()
                    st.session_state.pending_batch = None
                    st.rerun()
                except (OSError, ValueError):
                    st.error("Backend connection unavailable.")

        pending_query = st.session_state.get("pending_query")

        if pending_query and process.poll() is None:

            st.warning("External search approval required")

            st.text(pending_query)

            st.caption(
                "Approve only if the query contains no "
                "confidential information or private URLs."
            )

            col1, col2 = st.columns(2)

            with col1:

                if st.button("Approve Search"):

                    try:
                        process.stdin.write("y\n")
                        process.stdin.flush()
                        st.session_state.pending_query = None
                        st.rerun()

                    except (OSError, ValueError):
                        st.error("Backend connection unavailable.")

            with col2:

                if st.button("Skip this search"):

                    try:
                        process.stdin.write("n\n")
                        process.stdin.flush()
                        st.session_state.pending_query = None
                        st.rerun()

                    except (OSError, ValueError):
                        st.error("Backend connection unavailable.")

        if (
            process.poll() is None
            or not st.session_state.get("pipeline_reader_finished")
        ):

            st.info("Analysis in progress.")

            if st.button("Refresh Processing Logs"):
                st.rerun()

        elif process.returncode == 0:

            new_dir = st.session_state.get("new_output_dir")

            if new_dir:

                result_path = Path(new_dir).resolve()

                reports_root = (
                    ROOT / "outputs" / "reports"
                ).resolve()

                if (
                    result_path.is_relative_to(reports_root)
                    and validate_cached_results(result_path)
                ):

                    if not st.session_state.results_loaded:

                        st.session_state.active_output_dir = str(
                            result_path
                        )

                        st.session_state.results_loaded = True

                        st.rerun()

                    st.success(
                        "Analysis completed. New results loaded."
                    )

                    st.info(
                        "Open Executive Overview, "
                        "Remediation Priorities or Reports."
                    )

                else:
                    st.error("Final report files are missing.")

            else:
                st.error("Output directory was not received.")

        else:

            st.error(
                "Analysis stopped. Review the processing logs. To resume, re-upload the same report and context and explicitly enable resume/reuse; completed search decisions will be retained."
            )

    st.divider()

    st.subheader("How It Works")

    st.write("1. Extract vulnerabilities.")
    st.write("2. Optionally enrich findings with selected external searches; otherwise use original report data.")
    st.write("3. Calculate risk scores and rankings.")
    st.write("4. Generate PDF and JSON reports.")


elif page == "Vulnerability Explorer":

    st.title("Vulnerability Explorer")

    st.caption(
        "Search findings, compare enrichment results "
        "and review security recommendations."
    )

    if not original_records:

        st.info(
            "Extraction results are not available."
        )

    else:

        search = st.text_input(
            "Search vulnerabilities",
            placeholder=(
                "Search by title, finding number "
                "or CWE ID..."
            )
        ).lower().strip()

        selected_levels = st.multiselect(
            "Filter by risk level",
            options=LEVELS,
            default=LEVELS
        )

        visible_count = 0

        for original in original_records:

            key = index_key(
                original.get("index_number")
            )

            enriched = enriched_map.get(
                key, {}
            )

            priority = priority_map.get(
                key, {}
            )

            item = enriched or original

            title = item.get(
                "title", "Untitled finding"
            )

            cwe = item.get("cwe_id")

            cvss = original.get("cvss_score")

            level = priority.get(
                "priority_level",
                source_severity(cvss)
            )

            searchable = " ".join([
                str(title),
                str(original.get("title", "")),
                str(original.get("index_number")),
                str(cwe)
            ]).lower()

            if search and search not in searchable:
                continue

            if level not in selected_levels:
                continue

            visible_count += 1

            with st.expander(
                f"{safe(original.get('index_number'))}"
                f" | {title} | {level}"
            ):

                if enriched:
                    status = enriched.get("enrichment_status")
                    if status == "search_skipped":
                        st.info("External search skipped — original report data used")
                    elif status in ("no_usable_search_results", "no_supported_references"):
                        st.info("External evidence unavailable — original report data used")
                    elif status == "internet_enriched":
                        st.success("Internet enrichment available")
                    else:
                        st.info("Saved finding — enrichment status not recorded")

                else:

                    st.info(
                        "Original extracted finding"
                    )

                a, b, c = st.columns(3)

                a.metric(
                    "CVSS (source or estimated)",
                    item.get("cvss_score") if item.get("cvss_score") is not None else "Review needed"
                )

                b.metric(
                    "Final Risk Score",
                    priority.get("normalized_score")
                    if priority.get("normalized_score")
                    is not None
                    else "Pending"
                )

                c.metric(
                    "Priority Rank",
                    priority.get("rank", "Pending")
                )

                st.write(
                    "Risk classification:",
                    level
                )

                if not priority:

                    st.caption(
                        "Preliminary CVSS classification"
                    )

                st.caption(item.get("cvss_origin", "Legacy assessment"))
                if item.get("cvss_vector"):
                    st.code(item["cvss_vector"], language=None)
                st.write("CVSS rationale:", item.get("cvss_rationale", "Not recorded"))
                st.subheader("Business Impact Analysis")
                st.caption(item.get("business_analysis_basis", "Legacy assessment"))
                for label, value in item.get("business_analysis", {}).items():
                    st.write(label.replace("_", " ").title() + ":", value)
                render_html("### Classification")

                st.write(
                    "CWE:",
                    cwe or "Not identified"
                )

                st.write(
                    "OWASP:",
                    item.get("owasp_top_10")
                    or "Not identified"
                )

                st.write(
                    "CVE IDs:",
                    item.get("cve_ids")
                    or "None identified"
                )

                render_html("### Description")

                st.write(
                    item.get("description")
                    or "Not available"
                )

                if enriched:

                    with st.expander(
                        "Original vs Enriched Finding"
                    ):

                        col1, col2 = st.columns(2)

                        with col1:

                            render_html(
                                "**Original Report**"
                            )

                            st.write(
                                "Title:",
                                original.get("title")
                            )

                            st.write(
                                "CWE:",
                                original.get("cwe_id")
                            )

                            st.write(
                                original.get(
                                    "description"
                                )
                                or "Not available"
                            )

                        with col2:

                            render_html(
                                "**AI-Enriched Finding**"
                            )

                            st.write(
                                "Title:",
                                enriched.get("title")
                            )

                            st.write(
                                "CWE:",
                                enriched.get("cwe_id")
                            )

                            st.write(
                                enriched.get(
                                    "description"
                                )
                                or "Not available"
                            )

                render_html("### Remediation")

                recommendations = item.get(
                    "remediation", []
                )

                if recommendations:

                    for number, recommendation in enumerate(
                        recommendations,
                        start=1
                    ):

                        st.write(
                            f"{number}. {recommendation}"
                        )

                else:

                    st.caption(
                        "Recommendations unavailable."
                    )

                render_html("### Evidence References")

                poc = original.get("poc") or {}

                screenshots = poc.get(
                    "screenshots", []
                )

                if screenshots:

                    st.write(
                        f"{len(screenshots)} screenshot "
                        "references extracted."
                    )

                    for reference in screenshots:

                        st.code(
                            str(reference),
                            language=None
                        )

                    st.caption(
                        "Screenshot associations "
                        "require analyst verification."
                    )

                else:

                    st.caption(
                        "No screenshot references "
                        "available."
                    )

                render_html("### External References")

                links = item.get(
                    "reference_links", []
                )

                if links:

                    for link in links:

                        st.write(str(link))

                else:

                    st.caption(
                        "No external references available."
                    )

                if priority:

                    render_html(
                        "### Risk Justification"
                    )

                    st.write(
                        priority.get("justification")
                        or "Not available"
                    )

        st.caption(
            f"Showing {visible_count} findings"
        )


# ==================================================
# REMEDIATION PRIORITIES
# ==================================================

elif page == "Remediation Priorities":

    st.title("Remediation Priorities")

    st.caption(
        "Understand what to fix first, why it matters "
        "and how urgently it should be addressed."
    )

    if not priorities:

        st.info(
            "Complete vulnerability enrichment and "
            "final prioritization to view rankings."
        )

    else:

        df = pd.DataFrame(priorities)

        df = df.sort_values("rank")

        selected_levels = st.multiselect(
            "Priority filter",
            LEVELS,
            default=LEVELS
        )

        filtered = df[
            df["priority_level"].isin(
                selected_levels
            )
        ]

        table = filtered[
            [
                "rank",
                "index_number",
                "title",
                "normalized_score",
                "priority_level",
                "remediation_urgency"
            ]
        ].rename(columns={

            "rank": "Rank",
            "index_number": "Finding ID",
            "title": "Vulnerability",
            "normalized_score": "Risk Score",
            "priority_level": "Priority",
            "remediation_urgency": "Action"

        })

        st.dataframe(
            table,
            use_container_width=True,
            hide_index=True,
            column_config={

                "Risk Score":
                    st.column_config.ProgressColumn(
                        "Risk Score / 100",
                        min_value=0,
                        max_value=100,
                        format="%.2f"
                    )

            }
        )

        st.divider()

        st.subheader("Explainable AI Assessment")

        st.caption(
            "Review the factors behind each "
            "prioritization decision."
        )

        for item in filtered.to_dict("records"):

            with st.expander(
                f"Rank {item['rank']} — "
                f"{item['title']}"
            ):

                st.write(
                    "Remediation urgency:",
                    item["remediation_urgency"]
                )

                factors = item.get(
                    "scoring_factors", {}
                )

                for factor, score in factors.items():

                    name = factor.replace(
                        "_", " "
                    ).title()

                    if score is None:

                        st.write(
                            f"{name}: Not assessed"
                        )

                    else:

                        st.write(
                            f"{name}: {score}/10"
                        )

                        st.progress(
                            max(
                                0.0,
                                min(
                                    float(score) / 10,
                                    1.0
                                )
                            )
                        )

                render_html(
                    "### Why this priority?"
                )

                st.write(
                    item.get(
                        "justification",
                        "Not available"
                    )
                )

        st.caption(
            "Risk scores use the proposed POC "
            "methodology and require analyst review."
        )


# ==================================================
# REPORT DOWNLOADS
# ==================================================

elif page == "Reports":

    st.title("Security Reports")

    st.caption(
        "Export structured assessment results "
        "for review and remediation planning."
    )

    left, right = st.columns(2)

    with left:

        st.subheader("Final JSON Report")

        st.write(
            "Structured risk scores, ranking, "
            "scoring factors and justification."
        )

        json_file = (
            OUTPUTS / "final_priorities.json"
        )

        if priorities and json_file.exists():

            st.download_button(
                "Download JSON",
                data=json_file.read_bytes(),
                file_name="final_priorities.json",
                mime="application/json"
            )

        else:

            st.info("Awaiting final prioritization.")

    with right:

        st.subheader("Final PDF Report")

        st.write(
            "Readable security assessment report "
            "for analysts and decision-makers."
        )

        pdf_file = (
            OUTPUTS / "final_priorities.pdf"
        )

        if (
            priorities
            and pdf_file.exists()
            and json_file.exists()
            and pdf_file.stat().st_mtime
                >= json_file.stat().st_mtime
        ):

            st.download_button(
                "Download PDF",
                data=pdf_file.read_bytes(),
                file_name="final_priorities.pdf",
                mime="application/pdf"
            )

        else:

            st.info(
                "PDF report is pending or needs "
                "regeneration."
            )

    st.divider()

    st.subheader("Supporting Data")

    if extraction:

        st.download_button(
            "Download Extracted Vulnerabilities",
            data=json.dumps(
                extraction,
                indent=4,
                ensure_ascii=False
            ),
            file_name="vulnerabilities.json",
            mime="application/json"
        )

    if enrichment and enriched_records:

        st.download_button(
            "Download Enriched Vulnerabilities",
            data=json.dumps(
                {
                    "total_vulnerabilities":
                        len(enriched_records),
                    "vulnerabilities":
                        enriched_records
                },
                indent=4,
                ensure_ascii=False
            ),
            file_name="enriched_vulnerabilities.json",
            mime="application/json"
        )

    st.warning(
        "Reports may contain confidential security "
        "information. Share only with authorized users."
    )


# ==================================================
# FOOTER
# ==================================================

st.divider()

render_html("""
<div class="footer">

    <b style="color:#5EEAD4;">
        RiskIntel AI
    </b>

    <br>

    Intelligence · Evidence · Prioritization

    <br><br>

    Tech Bharat AI | Vulnerability Risk
    Prioritization POC

    <br>

    AI-assisted assessments require
    human security analyst verification.

</div>
""", unsafe_allow_html=True)


