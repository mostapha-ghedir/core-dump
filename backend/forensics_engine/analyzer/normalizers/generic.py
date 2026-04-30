from .base import BaseNormalizer
from typing import Dict, Any

class GenericNormalizer(BaseNormalizer):
    """Assume input JSON already matches our unified structure"""
    def normalize(self, data: Dict[str, Any]) -> Dict[str, Any]:
        # Here you could add type conversion / field renaming if needed
        return data