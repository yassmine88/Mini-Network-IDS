
import streamlit as st
import tempfile
import os
import pandas as pd
import plotly.express as px
from main import (
    read_pcap,
    detect_port_scans,
    detect_connection_flood,
    generate_report,
)

from main import (
    read_pcap,
    detect_port_scans,
    detect_connection_flood,
)

# ==========================================
# PAGE CONFIGURATION
# ==========================================

st.set_page_config(
    page_title="Mini Network IDS",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# ==========================================
# CUSTOM DARK THEME
# ==========================================

st.markdown("""
<style>

/* Main application background */
.stApp {
    background-color: #0B1120;
    color: #E2E8F0;
}

/* Main content spacing */
.block-container {
    padding-top: 2rem;
    padding-bottom: 2rem;
}

/* Main title */
h1 {
    color: #F8FAFC !important;
    font-weight: 700 !important;
}

/* Section headings */
h2, h3 {
    color: #E2E8F0 !important;
}

/* Paragraph text */
p, label {
    color: #94A3B8;
}

/* Sidebar */
[data-testid="stSidebar"] {
    background-color: #111827;
    border-right: 1px solid #1E293B;
}

/* Divider */
hr {
    border-color: #1E293B;
}

/* Information boxes */
[data-testid="stAlert"] {
    background-color: #172554;
    border: 1px solid #1D4ED8;
    color: #BFDBFE;
    border-radius: 8px;
}

/* Buttons */
.stButton > button {
    background-color: #2563EB;
    color: white;
    border: none;
    border-radius: 8px;
    padding: 0.5rem 1rem;
    font-weight: 600;
}

.stButton > button:hover {
    background-color: #1D4ED8;
    color: white;
    border: none;
}

</style>
""", unsafe_allow_html=True)

# ==========================================
# SIDEBAR
# ==========================================


with st.sidebar:
    st.title("🛡️ MINI IDS")

    st.caption("NETWORK SECURITY MONITORING")

    st.divider()

    st.markdown("### Navigation")

    page = st.radio(
        "Select a page",
        [
            "🏠 Dashboard",
            "📡 Traffic Analysis",
            "🚨 Security Alerts",
            "📄 Reports"
        ],
        label_visibility="collapsed"
    )

    st.divider()

    st.markdown("### System Status")
    st.success("Detection Engine Ready")
    st.caption("Mode: Offline PCAP Analysis")
    st.write("Current page:", page)


# ==========================================
# MAIN DASHBOARD
# ==========================================

st.title("Network Security Dashboard")

st.caption(
    "Monitor network traffic and identify potentially suspicious activity."
)

st.divider()


st.subheader("Overview")

# Retrieve the latest analysis results
analyzed = st.session_state.get("analyzed", False)
records = st.session_state.get("records", [])
alerts = st.session_state.get("alerts", [])

packets_count = len(records) if analyzed else 0
alerts_count = len(alerts) if analyzed else 0

suspicious_ips = (
    len(set(alert["src_ip"] for alert in alerts))
    if analyzed else 0
)

detection_status = "COMPLETED" if analyzed else "READY"

col1, col2, col3, col4 = st.columns(4)

with col1:
    st.metric("Packets Analyzed", packets_count)

with col2:
    st.metric("Security Alerts", alerts_count)

with col3:
    st.metric("Suspicious IPs", suspicious_ips)

with col4:
    st.metric("Detection Status", detection_status)


st.divider()


st.subheader("PCAP File Analysis")

st.write(
    "Upload a network capture file to prepare it for security analysis."
)


uploaded_file = st.file_uploader(
    "Choose a PCAP file",
    type=["pcap", "cap"],
    help="Select a saved network capture file."
)

if uploaded_file is not None:

    st.success("PCAP file uploaded successfully!")

    col1, col2 = st.columns(2)

    with col1:
        st.write("**File name:**")
        st.write(uploaded_file.name)

    with col2:
        st.write("**File size:**")
        st.write(f"{uploaded_file.size / 1024:.2f} KB")

    if st.button("🔍 Analyze Network Traffic", type="primary"):

        temp_path = None

        try:
            # Save uploaded file temporarily
            with tempfile.NamedTemporaryFile(
                suffix=".pcap",
                delete=False
            ) as temp_file:
                temp_file.write(uploaded_file.getvalue())
                temp_path = temp_file.name

            with st.spinner("Analyzing network traffic..."):

                # Read packets
                records = read_pcap(temp_path)

                # Run detection algorithms
                port_scan_alerts = detect_port_scans(records)
                flood_alerts = detect_connection_flood(records)

                # Combine alerts
                alerts = port_scan_alerts + flood_alerts

                # Save results for later dashboard use
                st.session_state["records"] = records
                st.session_state["alerts"] = alerts
                st.session_state["analyzed"] = True
                st.rerun()

            st.success("Network analysis completed!")

        except Exception as error:
            st.error(f"Analysis failed: {error}")

        finally:
            # Remove temporary file
            if temp_path and os.path.exists(temp_path):
                os.remove(temp_path)

if st.session_state.get("analyzed", False):

    records = st.session_state["records"]
    alerts = st.session_state["alerts"]

    st.divider()
    st.subheader("Analysis Results")

    col1, col2, col3 = st.columns(3)

    with col1:
        st.metric("Packets Analyzed", len(records))

    with col2:
        st.metric("Security Alerts", len(alerts))

    with col3:
        suspicious_ips = len(set(
            alert["src_ip"] for alert in alerts
        ))
        st.metric("Suspicious IPs", suspicious_ips)

    
    st.divider()
    st.subheader("🚨 Security Alerts")

    if alerts:

        st.warning("Potentially suspicious activity detected!")

        # Prepare alert data for the table
        alert_data = []

        for alert in alerts:

            alert_data.append({
                "Alert Type": alert["type"],
                "Source IP": alert["src_ip"],
                "Destination IP": alert.get("dst_ip", "N/A"),
                "Detected Activity": (
                    f"{alert['port_count']} unique ports"
                    if alert["type"] == "Possible Port Scan"
                    else f"{alert['connection_count']} packets "
                         f"in {alert['time_window']} seconds"
                )
            })

        alerts_df = pd.DataFrame(alert_data)

        st.dataframe(
            alerts_df,
            use_container_width=True,
            hide_index=True
        )

    else:
        st.success("No suspicious activity detected.")

    st.divider()
    st.subheader("📊 Network Traffic Analysis")

    # Protocol distribution
    if records:

        protocol_counts = pd.Series(
            [record["protocol"] for record in records]
        ).value_counts().reset_index()

        protocol_counts.columns = ["Protocol", "Packets"]

        fig = px.pie(
            protocol_counts,
            names="Protocol",
            values="Packets",
            title="Protocol Distribution",
            hole=0.55,
            template="plotly_dark"
        )

        fig.update_layout(
            paper_bgcolor="#0B1120",
            plot_bgcolor="#0B1120",
            font_color="#E2E8F0"
        )

        st.plotly_chart(fig, use_container_width=True)

        # Packet activity over time
        traffic_df = pd.DataFrame(records)

        traffic_df["Time"] = pd.to_datetime(
            traffic_df["timestamp"],
            unit="s"
        )

        time_fig = px.histogram(
            traffic_df,
            x="Time",
            nbins=20,
            title="Packet Activity Over Time",
            labels={"Time": "Timestamp", "count": "Packets"},
            template="plotly_dark"
        )

        time_fig.update_layout(
            paper_bgcolor="#0B1120",
            plot_bgcolor="#0B1120",
            font_color="#E2E8F0"
        )

        st.plotly_chart(
            time_fig,
            use_container_width=True
        )

        # Top source IP addresses
        source_counts = (
            traffic_df["src_ip"]
            .value_counts()
            .reset_index()
        )

        source_counts.columns = ["Source IP", "Packets"]

        source_fig = px.bar(
            source_counts,
            x="Source IP",
            y="Packets",
            title="Top Source IP Addresses",
            template="plotly_dark"
        )

        source_fig.update_layout(
            paper_bgcolor="#0B1120",
            plot_bgcolor="#0B1120",
            font_color="#E2E8F0"
        )

        st.plotly_chart(
            source_fig,
            use_container_width=True
        )



# ==========================================
# REPORT EXPORT
# ==========================================

st.divider()
st.subheader("📄 Security Report")

if st.session_state.get("analyzed", False):

    alerts = st.session_state["alerts"]

    # Generate CSV report in memory
    import csv
    import io

    report_buffer = io.StringIO()

    fieldnames = [
        "type",
        "src_ip",
        "dst_ip",
        "port_count",
        "connection_count",
        "time_window",
        "ports",
    ]

    writer = csv.DictWriter(
        report_buffer,
        fieldnames=fieldnames,
        extrasaction="ignore"
    )

    writer.writeheader()

    for alert in alerts:
        row = alert.copy()

        if "ports" in row:
            row["ports"] = ", ".join(map(str, row["ports"]))

        writer.writerow(row)

    st.download_button(
        label="⬇️ Download Security Report (CSV)",
        data=report_buffer.getvalue(),
        file_name="ids_security_report.csv",
        mime="text/csv",
        use_container_width=True
    )

else:
    st.info("Run a PCAP analysis first to generate a report.")

