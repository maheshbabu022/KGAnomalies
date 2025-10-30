import re
import networkx as nx
import matplotlib.pyplot as plt
from datetime import datetime

# ------------------------------------------------------------------
# Updated LOG_PATTERN based on your syslog examples
# ------------------------------------------------------------------
LOG_PATTERN = re.compile(
    r"^(?P<month>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>[^\s]+)\s+"
    r"(?P<process>[a-zA-Z0-9_\-\/\[\]\.]+)"
    r"(?:\[(?P<pid>\d+)\])?:\s+"
    r"(?P<message>.*)$"
)

# ------------------------------------------------------------------
# Function: parse_syslog_line
# Parses one syslog line into structured data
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
# Function: ingest_file
# Reads syslog file line by line and returns structured log entries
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
# Function: build_knowledge_graph
# Builds a knowledge graph from the parsed syslog entries
# ------------------------------------------------------------------
def build_knowledge_graph(entries):
    G = nx.DiGraph()

    for entry in entries:
        proc = entry["process"]
        msg = entry["message"]

        # Detect relationships or outcomes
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

        # Build nodes and edges
        G.add_node(proc, type="process")
        G.add_node(status, type="status")
        G.add_edge(proc, status, label=msg[:60])  # short summary in edge label

    return G

# ------------------------------------------------------------------
# Function: visualize_graph
# ------------------------------------------------------------------
def visualize_graph(G):
    plt.figure(figsize=(14, 8))
    pos = nx.spring_layout(G, k=0.5)
    nx.draw(
        G,
        pos,
        with_labels=True,
        node_size=2000,
        node_color="lightblue",
        font_size=8,
        font_weight="bold",
        arrows=True,
    )
    labels = nx.get_edge_attributes(G, 'label')
    nx.draw_networkx_edge_labels(G, pos, edge_labels=labels, font_size=7)
    plt.title("Syslog Knowledge Graph", fontsize=14)
    plt.show()

# ------------------------------------------------------------------
# MAIN EXECUTION
# ------------------------------------------------------------------
if __name__ == "__main__":
    syslog_path = "/home/edgeblr/CodeExplore/KGexplore/syslog"   # adjust if needed
    entries = ingest_file(syslog_path)
    print(f"Parsed {len(entries)} log entries.")

    graph = build_knowledge_graph(entries)
    print(f"Graph has {graph.number_of_nodes()} nodes and {graph.number_of_edges()} edges.")

    visualize_graph(graph)

