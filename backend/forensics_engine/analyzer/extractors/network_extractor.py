from ..schemas import NetworkConnectionModel
from typing import List, Dict, Any

class NetworkExtractor:
    @staticmethod
    def extract(data: Dict[str, Any]) -> List[NetworkConnectionModel]:
        conns = []
        for c in data.get("network_connections", []):
            try:
                conns.append(NetworkConnectionModel(
                    pid=c["pid"],
                    local_address=c["local_address"],
                    local_port=c["local_port"],
                    remote_address=c["remote_address"],
                    remote_port=c["remote_port"],
                    protocol=c["protocol"],
                    state=c.get("state"),
                    create_time=c.get("create_time"),
                    is_suspicious=c.get("is_suspicious", False),
                    flags=c.get("flags", [])
                ))
            except KeyError:
                continue
        return conns