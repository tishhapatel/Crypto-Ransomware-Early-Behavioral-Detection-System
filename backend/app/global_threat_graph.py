import networkx as nx
import logging
from typing import Dict, Any, List

logger = logging.getLogger(__name__)

class GlobalThreatGraph:
    """
    Tier-8 Elite EDR: Global Threat Intelligence Graph
    Aggregates telemetry across all endpoints/tenants to detect distributed
    campaigns, build cross-machine attack graphs, and perform threat attribution.
    """
    def __init__(self):
        self.graph = nx.DiGraph()

    def ingest_global_event(self, event: Dict[str, Any]):
        """Ingest telemetry and merge into the global attack graph."""
        tenant = event.get("tenant_id", "default")
        host = event.get("hostname", "unknown")
        pid = event.get("process_id")
        pname = event.get("process_name")
        ip = event.get("ip_address")
        
        node_id = f"{tenant}:{host}:{pid}:{pname}"
        
        if not self.graph.has_node(node_id):
            self.graph.add_node(
                node_id, 
                type="process",
                tenant=tenant,
                host=host,
                name=pname,
                risk=event.get("anomaly_score", 0)
            )
            
        # Correlate with global IPs/Domains (C2 clustering)
        if ip:
            net_id = f"IP:{ip}"
            self.graph.add_node(net_id, type="network_target")
            self.graph.add_edge(node_id, net_id, relation="connected_to")

    def detect_campaigns(self) -> List[Dict[str, Any]]:
        """
        Cluster similar attacks across tenants to identify global campaigns.
        """
        campaigns = []
        try:
            # Find connected components (attack clusters)
            clusters = list(nx.weakly_connected_components(self.graph))
            for cluster in clusters:
                if len(cluster) > 5: # Threshold for a distributed campaign
                    campaign_risk = 0
                    hosts_involved = set()
                    tenants_involved = set()
                    
                    for n in cluster:
                        node_data = self.graph.nodes[n]
                        campaign_risk += node_data.get("risk", 0)
                        if "host" in node_data:
                            hosts_involved.add(node_data["host"])
                            tenants_involved.add(node_data["tenant"])
                            
                    campaigns.append({
                        "campaign_id": f"CAMPAIGN-{hash(str(cluster))}",
                        "nodes_count": len(cluster),
                        "tenants_affected": len(tenants_involved),
                        "hosts_affected": len(hosts_involved),
                        "cumulative_risk": campaign_risk
                    })
        except Exception as e:
            logger.error(f"Campaign detection failed: {e}")
            
        return campaigns

global_threat_graph = GlobalThreatGraph()
