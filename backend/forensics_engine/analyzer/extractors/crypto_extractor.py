# backend/forensics_engine/analyzer/extractors/crypto_extractor.py
"""
Crypto Material Extractor - Finds cryptographic materials in memory
==================================================================
Searches for keys, passwords, and certificates in memory dumps.
"""

from typing import Dict, List, Any, Optional
import re
import logging

logger = logging.getLogger(__name__)


class CryptoExtractor:
    """
    Extracts cryptographic materials from memory artifacts.
    Looks for:
    - RSA private keys
    - AES keys
    - Passwords
    - Certificates
    - API keys / tokens
    """
    
    # Patterns for crypto material detection
    PATTERNS = {
        'RSA_PRIVATE_KEY': [
            r'-----BEGIN RSA PRIVATE KEY-----',
            r'-----BEGIN PRIVATE KEY-----',
            r'-----BEGIN RSA PRIVATE KEY BLOCK-----',
        ],
        'PASSWORD': [
            r'password["\s:=]+([^\s"]{4,})',
            r'pwd["\s:=]+([^\s"]{4,})',
            r'passwd["\s:=]+([^\s"]{4,})',
            r'pass["\s:=]+([^\s"]{4,})',
            r'--password[=\s]+([^\s]+)',
        ],
        'API_KEY': [
            r'api[_-]?key["\s:=]+["\']?([a-zA-Z0-9_\-]{16,})["\']?',
            r'apikey["\s:=]+["\']?([a-zA-Z0-9_\-]{16,})["\']?',
            r'token["\s:=]+["\']?([a-zA-Z0-9_\-\.]{16,})["\']?',
            r'access[_-]?token["\s:=]+["\']?([a-zA-Z0-9_\-]{16,})["\']?',
        ],
        'AWS_KEY': [
            r'AKIA[0-9A-Z]{16}',
        ],
        'BASE64_KEY': [
            r'[A-Za-z0-9+/]{40,}={0,2}',  # Long base64 strings (potential keys)
        ],
    }
    
    # Suspicious strings that might indicate crypto operations
    CRYPTO_INDICATORS = [
        'CryptEncrypt',
        'CryptDecrypt',
        'BCryptEncrypt',
        'BCryptDecrypt',
        'RtlEncryptMemory',
        'RtlDecryptMemory',
        'CryptProtectData',
        'CryptUnprotectData',
    ]
    
    def __init__(self):
        self.findings: List[Dict[str, Any]] = []
        
    @staticmethod
    def extract(data: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Extract cryptographic materials from all available data.
        
        Args:
            data: Dictionary containing extracted artifacts
            
        Returns:
            List of crypto material findings
        """
        extractor = CryptoExtractor()
        
        # Extract from suspicious strings
        strings = data.get('suspicious_strings', [])
        if isinstance(strings, list):
            for s in strings:
                if isinstance(s, dict):
                    value = s.get('value', '')
                else:
                    value = str(s)
                extractor._analyze_string(value, s.get('pid'), s.get('process_name'))
        
        # Also check raw strings if available
        raw_strings = data.get('strings', [])
        if isinstance(raw_strings, list):
            for s in raw_strings:
                if isinstance(s, dict):
                    value = s.get('value', '')
                else:
                    value = str(s)
                extractor._analyze_string(value, None, None)
        
        # Analyze process command lines for embedded passwords
        processes = data.get('processes', [])
        for proc in processes:
            cmdline = proc.get('command_line', '')
            if cmdline:
                extractor._analyze_command_line(cmdline, proc.get('pid'), proc.get('name'))
        
        # Check for crypto indicators in process DLLs
        extractor._analyze_crypto_dlls(data.get('dlls', []))
        
        return extractor.findings
    
    def _analyze_string(self, value: str, pid: Optional[int] = None, 
                       process_name: Optional[str] = None) -> None:
        """Analyze a string for crypto materials"""
        if not value or len(value) < 4:
            return
            
        value_lower = value.lower()
        
        # Check for RSA private keys
        if '-----begin' in value_lower and ('rsa' in value_lower or 'private' in value_lower):
            self.findings.append({
                'material_type': 'RSA_PRIVATE_KEY',
                'pid': pid,
                'process_name': process_name,
                'address': None,
                'key_size': None,
                'description': 'RSA private key found in memory',
                'snippet': value[:100] + '...' if len(value) > 100 else value
            })
            return
        
        # Check for passwords in strings
        for pattern in self.PATTERNS.get('PASSWORD', []):
            match = re.search(pattern, value, re.IGNORECASE)
            if match:
                self.findings.append({
                    'material_type': 'PASSWORD',
                    'pid': pid,
                    'process_name': process_name,
                    'address': None,
                    'key_size': None,
                    'description': 'Potential password found',
                    'snippet': match.group(1)[:50]
                })
                break
        
        # Check for API keys
        for pattern in self.PATTERNS.get('API_KEY', []):
            match = re.search(pattern, value, re.IGNORECASE)
            if match:
                self.findings.append({
                    'material_type': 'API_KEY',
                    'pid': pid,
                    'process_name': process_name,
                    'address': None,
                    'key_size': len(match.group(1)),
                    'description': 'Potential API key/token found',
                    'snippet': match.group(1)[:20] + '...'
                })
                break
        
        # Check for AWS keys
        for pattern in self.PATTERNS.get('AWS_KEY', []):
            if re.search(pattern, value):
                self.findings.append({
                    'material_type': 'AWS_ACCESS_KEY',
                    'pid': pid,
                    'process_name': process_name,
                    'address': None,
                    'key_size': 20,
                    'description': 'AWS access key found',
                    'snippet': value[:20]
                })
                break
    
    def _analyze_command_line(self, cmdline: str, pid: int, 
                             process_name: str) -> None:
        """Analyze command line for embedded credentials"""
        # Check for password arguments
        password_patterns = [
            (r'-password[=\s]+([^\s]+)', 'Command line password'),
            (r'--password[=\s]+([^\s]+)', 'Command line password'),
            (r'-p[=\s]+([^\s]+)', 'Potential password'),
            (r'/pwd[=\s]+([^\s]+)', 'Command line password'),
        ]
        
        for pattern, description in password_patterns:
            match = re.search(pattern, cmdline, re.IGNORECASE)
            if match:
                self.findings.append({
                    'material_type': 'PASSWORD',
                    'pid': pid,
                    'process_name': process_name,
                    'address': None,
                    'key_size': len(match.group(1)),
                    'description': description,
                    'snippet': match.group(1)[:20] + '...' if len(match.group(1)) > 20 else match.group(1)
                })
                break
        
        # Check for API keys in environment
        env_patterns = [
            (r'API_KEY=([^\s]+)', 'Environment API key'),
            (r'APIKEY=([^\s]+)', 'Environment API key'),
            (r'TOKEN=([^\s]+)', 'Environment token'),
        ]
        
        for pattern, description in env_patterns:
            match = re.search(pattern, cmdline, re.IGNORECASE)
            if match:
                self.findings.append({
                    'material_type': 'API_KEY',
                    'pid': pid,
                    'process_name': process_name,
                    'address': None,
                    'key_size': len(match.group(1)),
                    'description': description,
                    'snippet': match.group(1)[:20] + '...'
                })
                break
    
    def _analyze_crypto_dlls(self, dlls: List[Dict]) -> None:
        """Analyze loaded DLLs for crypto-related libraries"""
        crypto_dlls = [
            'crypt32.dll',
            'cryptnet.dll',
            'bcrypt.dll',
            'ncrypt.dll',
            'rsaenh.dll',
            'security.dll',
            'wintrust.dll',
        ]
        
        crypto_processes = set()
        
        for dll in dlls:
            dll_path = dll.get('path', '').lower()
            dll_name = dll.get('dll_name', '').lower()
            
            for crypto_dll in crypto_dlls:
                if crypto_dll in dll_path or crypto_dll in dll_name:
                    pid = dll.get('pid')
                    if pid:
                        crypto_processes.add(pid)
        
        # Add findings for processes with crypto DLLs
        # (These are not suspicious by themselves, but worth noting)
        # This is informational only, so we don't add to findings


def extract_crypto_materials(data: Dict[str, Any]) -> List[Dict[str, Any]]:
    """
    Convenience function to extract crypto materials from data.
    
    Args:
        data: Dictionary containing all extracted artifacts
        
    Returns:
        List of crypto material findings
    """
    return CryptoExtractor.extract(data)
