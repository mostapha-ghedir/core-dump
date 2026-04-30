
from abc import ABC, abstractmethod
from typing import Dict, Any

class BaseNormalizer(ABC):
    @abstractmethod
    def normalize(self, data: Dict[str, Any]) -> Dict[str, Any]:
        """Return unified dict structure"""
        pass