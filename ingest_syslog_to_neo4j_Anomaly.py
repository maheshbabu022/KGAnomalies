import re
import networkx as nx
import matplotlib.pyplot as plt
from datetime import datetime
from collections import Counter

# ------------------------------------------------------------------
# LOG PATTERN (unchanged)
# ------------------------------------------------------------------
LOG_PATTERN = re.compile(
    r"^(?P<month>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>[^\s]+)\s+"
    r"(?P<process>[a-zA-Z0-9_\-\/\[\]\.]+)"
    r"(?:\[(?P<pid>\d+)\])?:\s+"
    r"(?P<message>.*)$"
)

# ------------------------------------------------------------------
# Parse syslog line
# ------------------------------------------------------------------
def parse_syslog_line(line: str):
    match = LOG_PATTERN.match(line)
    if not match:
        return None
    parts = match.groupdict()
    timestamp_str = f"{parts['month']} {parts['day']} {datetime.now().year} {parts['time']}"
    try:
        timestamp = datetime.strptime(timestamp_str, "%b %d %Y %H:%M:%S")
    except ValueError:
        timestamp = None

    return {
        "timestamp": timestamp,
        "host": parts["host"],
        "process": parts["process"],
        "pid": parts["pid"],
        "message": parts["message"]
    }

# ------------------------------------------------------------------
# Ingest syslog file
# ------------------------------------------------------------------
def ingest_file(filepath: str):
    entries = []
    with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            parsed = parse_syslog_line(line.strip())
            if parsed:
                entries.append(parsed)
    return entries

# ------------------------------------------------------------------
# Build Knowledge Graph
# ------------------------------------------------------------------
def build_knowledge_graph(entries):
    G = nx.DiGraph()

    for entry in entries:
        proc = entry["process"]
        msg = entry["message"]

        # Classify status
        if "failed" in msg.lower():
            status = "failure"
        elif "started" in msg.lower() or "starting" in msg.lower():
            status = "start"
        elif "finished" in msg.lower() or "successfully" in msg.lower():
            status = "success"
        elif "exit" in msg.lower():
            status = "exit"
        else:
            status = "info"

        # Add nodes and edges
        G.add_node(proc, type="process")
        G.add_node(status, type="status")
        G.add_edge(proc, status, label=msg[:60])  # edge with short message

    return G

# ------------------------------------------------------------------
# Tag anomalies
# ------------------------------------------------------------------
def tag_anomalies(G):
    anomalies = []

    # Count how many edges point to each status
    status_counts = Counter([v for _, v in G.edges()])

    # Heuristic 1: Rare statuses
    for node in G.nodes():
        if G.nodes[node].get("type") == "status" and status_counts[node] < 2:
            G.nodes[node]["anomaly"] = True
            G.nodes[node]["reason"] = f"Rare status occurrence ({status_counts[node]} times)"
            anomalies.append(node)

    # Heuristic 2: Processes with high failure or exit edges
    for proc in [n for n, d in G.nodes(data=True) if d.get("type") == "process"]:
        edges = list(G.out_edges(proc, data=True))
        failure_edges = [e for e in edges if e[1] in ("failure", "exit")]
        if len(failure_edges) >= 3:  # arbitrary threshold
            G.nodes[proc]["anomaly"] = True
            G.nodes[proc]["reason"] = f"High number of failure/exit events ({len(failure_edges)})"
            anomalies.append(proc)

    # Heuristic 3: Isolated or low-connectivity nodes
    for node in G.nodes():
        if G.degree(node) <= 1:
            G.nodes[node]["anomaly"] = True
            G.nodes[node]["reason"] = "Low connectivity"
            anomalies.append(node)

    return anomalies

# ------------------------------------------------------------------
# Visualization (updated to highlight anomalies)
# ------------------------------------------------------------------
def visualize_graph(G):
    plt.figure(figsize=(14, 8))
    pos = nx.spring_layout(G, k=0.5, seed=42)

    node_colors = [
        "red" if G.nodes[n].get("anomaly") else "lightblue"
        for n in G.nodes()
    ]

    edge_colors = []
    for u, v in G.edges():
        if G.nodes[u].get("anomaly") or G.nodes[v].get("anomaly"):
            edge_colors.append("orange")
        else:
            edge_colors.append("gray")

    nx.draw(
        G,
        pos,
        with_labels=True,
        node_size=2000,
        node_color=node_colors,
        font_size=8,
        font_weight="bold",
        edge_color=edge_colors,
        arrows=True,
    )
    labels = nx.get_edge_attributes(G, 'label')
    nx.draw_networkx_edge_labels(G, pos, edge_labels=labels, font_size=7)
    plt.title("Syslog Knowledge Graph with Anomaly Tagging", fontsize=14)
    plt.show()

# ------------------------------------------------------------------
# MAIN EXECUTION
# ------------------------------------------------------------------
if __name__ == "__main__":
    syslog_path = "/home/edgeblr/CodeExplore/KGexplore/syslog"  # update as needed
    entries = ingest_file(syslog_path)
    print(f"Parsed {len(entries)} log entries.")

    graph = build_knowledge_graph(entries)
    print(f"Graph has {graph.number_of_nodes()} nodes and {graph.number_of_edges()} edges.")

    anomalies = tag_anomalies(graph)
    print("\nDetected Anomalies:")
    for a in anomalies:
        print(f" - {a}: {graph.nodes[a].get('reason', '')}")

    visualize_graph(graph)

