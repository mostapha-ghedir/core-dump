from ..schemas import DLLModel
from typing import List, Dict, Any

class DLLExtractor:
    @staticmethod
    def extract(data: Dict[str, Any]) -> List[DLLModel]:
        dlls: List[DLLModel] = []
        for d in data.get("dlls", []):
            try:
                dlls.append(DLLModel(
                    pid=d["pid"],
                    dll_name=d["dll_name"],
                    path=d.get("path"),
                    base_address=d.get("base_address"),
                    size=d.get("size"),
                    load_time=d.get("load_time"),
                    is_suspicious=d.get("is_suspicious", False),
                    is_unsigned=d.get("is_unsigned", False),
                    flags=d.get("flags", [])
                ))
            except KeyError:
                continue
        return dlls