# backend/forensics_engine/analyzer/extractors/timeline_extractor.py
"""
Timeline Extractor - Builds attack timeline from memory artifacts
=================================================================
Extracts and correlates events from various sources to build
a chronological timeline of system activities.
"""

from typing import Dict, List, Any, Optional
from datetime import datetime
import logging

logger = logging.getLogger(__name__)


class TimelineExtractor:
    """
    Extracts timeline events from memory artifacts to reconstruct
    the sequence of activities for forensic analysis.
    """
    
    def __init__(self):
        self.events: List[Dict[str, Any]] = []
        
    @staticmethod
    def extract(data: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Extract timeline events from all available data sources.
        
        Args:
            data: Dictionary containing all extracted artifacts
            
        Returns:
            List of timeline events sorted by timestamp
        """
        extractor = TimelineExtractor()
        
        # Extract from processes
        extractor._extract_process_events(data.get('processes', []))
        
        # Extract from threads
        extractor._extract_thread_events(data.get('threads', []))
        
        # Extract from DLLs
        extractor._extract_dll_events(data.get('dlls', []))
        
        # Extract from network connections
        extractor._extract_network_events(data.get('network_connections', []))
        
        # Extract from registry (autoruns)
        extractor._extract_registry_events(data.get('autoruns', []))
        
        # Extract from scheduled tasks
        extractor._extract_scheduled_task_events(data.get('scheduled_tasks', []))
        
        # Extract from WMI subscriptions
        extractor._extract_wmi_events(data.get('wmi_subscriptions', []))
        
        # Extract from psscan (hidden processes)
        extractor._extract_hidden_process_events(
            data.get('psscan', []),
            data.get('processes', [])
        )
        
        # Sort by timestamp
        extractor.events.sort(key=lambda x: x.get('timestamp', '') or '')
        
        return extractor.events
    
    def _add_event(self, timestamp: Any, event_type: str, pid: Optional[int], 
                   process_name: str, description: str, details: Dict[str, Any] = None):
        """Add an event to the timeline"""
        if timestamp:
            self.events.append({
                'timestamp': str(timestamp) if timestamp else None,
                'event_type': event_type,
                'pid': pid,
                'process_name': process_name,
                'description': description,
                'details': details or {}
            })
    
    def _extract_process_events(self, processes: List[Dict]) -> None:
        """Extract events from process list"""
        for proc in processes:
            try:
                self._add_event(
                    timestamp=proc.get('create_time'),
                    event_type='process_created',
                    pid=proc.get('pid'),
                    process_name=proc.get('name', ''),
                    description=f"Process {proc.get('name')} started (PID: {proc.get('pid')})",
                    details={
                        'ppid': proc.get('ppid'),
                        'path': proc.get('path'),
                        'command_line': proc.get('command_line')
                    }
                )
                
                # Add exit event if process has exited
                if proc.get('exit_time'):
                    self._add_event(
                        timestamp=proc.get('exit_time'),
                        event_type='process_terminated',
                        pid=proc.get('pid'),
                        process_name=proc.get('name', ''),
                        description=f"Process {proc.get('name')} terminated",
                        details={'exit_code': proc.get('exit_code')}
                    )
            except Exception as e:
                logger.debug(f"Process timeline extraction error: {e}")
    
    def _extract_thread_events(self, threads: List[Dict]) -> None:
        """Extract events from thread information"""
        for thread in threads:
            try:
                self._add_event(
                    timestamp=None,  # Threads often don't have timestamp
                    event_type='thread_created',
                    pid=thread.get('pid'),
                    process_name=thread.get('process_name', ''),
                    description=f"New thread created (TID: {thread.get('tid')})",
                    details={
                        'tid': thread.get('tid'),
                        'start_address': thread.get('start_address'),
                        'priority': thread.get('priority'),
                        'state': thread.get('state')
                    }
                )
            except Exception as e:
                logger.debug(f"Thread timeline extraction error: {e}")
    
    def _extract_dll_events(self, dlls: List[Dict]) -> None:
        """Extract DLL loading events"""
        seen_dlls = {}  # Track unique DLL loads per process
        
        for dll in dlls:
            try:
                pid = dll.get('pid')
                dll_name = dll.get('dll_name', '')
                
                # Avoid duplicates
                key = f"{pid}-{dll_name}"
                if key in seen_dlls:
                    continue
                seen_dlls[key] = True
                
                self._add_event(
                    timestamp=dll.get('load_time'),
                    event_type='dll_loaded',
                    pid=pid,
                    process_name='',
                    description=f"DLL loaded: {dll_name}",
                    details={
                        'dll_name': dll_name,
                        'path': dll.get('path'),
                        'base_address': dll.get('base_address')
                    }
                )
            except Exception as e:
                logger.debug(f"DLL timeline extraction error: {e}")
    
    def _extract_network_events(self, connections: List[Dict]) -> None:
        """Extract network connection events"""
        for conn in connections:
            try:
                self._add_event(
                    timestamp=conn.get('create_time'),
                    event_type='network_connection',
                    pid=conn.get('pid'),
                    process_name=conn.get('process_name', ''),
                    description=f"Network connection to {conn.get('remote_address')}:{conn.get('remote_port')}",
                    details={
                        'local_address': conn.get('local_address'),
                        'local_port': conn.get('local_port'),
                        'remote_address': conn.get('remote_address'),
                        'remote_port': conn.get('remote_port'),
                        'protocol': conn.get('protocol'),
                        'state': conn.get('state')
                    }
                )
            except Exception as e:
                logger.debug(f"Network timeline extraction error: {e}")
    
    def _extract_registry_events(self, autoruns: List[Dict]) -> None:
        """Extract registry modification events"""
        for entry in autoruns:
            try:
                self._add_event(
                    timestamp=None,
                    event_type='registry_persistence',
                    pid=None,
                    process_name='',
                    description=f"Registry persistence: {entry.get('name')} -> {entry.get('path')}",
                    details={
                        'type': entry.get('type'),
                        'name': entry.get('name'),
                        'path': entry.get('path')
                    }
                )
            except Exception as e:
                logger.debug(f"Registry timeline extraction error: {e}")
    
    def _extract_scheduled_task_events(self, tasks: List[Dict]) -> None:
        """Extract scheduled task events"""
        for task in tasks:
            try:
                self._add_event(
                    timestamp=None,
                    event_type='scheduled_task',
                    pid=None,
                    process_name='',
                    description=f"Scheduled task: {task.get('task_name')}",
                    details={
                        'task_name': task.get('task_name'),
                        'path': task.get('path'),
                        'command': task.get('command'),
                        'trigger': task.get('trigger'),
                        'state': task.get('state')
                    }
                )
            except Exception as e:
                logger.debug(f"Scheduled task timeline extraction error: {e}")
    
    def _extract_wmi_events(self, wmi_subs: List[Dict]) -> None:
        """Extract WMI subscription events"""
        for sub in wmi_subs:
            try:
                self._add_event(
                    timestamp=None,
                    event_type='wmi_subscription',
                    pid=None,
                    process_name='',
                    description=f"WMI subscription: {sub.get('class')}",
                    details={
                        'namespace': sub.get('namespace'),
                        'class': sub.get('class'),
                        'query': sub.get('query'),
                        'consumer': sub.get('consumer')
                    }
                )
            except Exception as e:
                logger.debug(f"WMI timeline extraction error: {e}")
    
    def _extract_hidden_process_events(self, psscan: List[Dict], pslist: List[Dict]) -> None:
        """Extract hidden process events (DKOM detection)"""
        try:
            # Get PIDs from pslist
            pslist_pids = {p.get('pid') for p in pslist if p.get('pid')}
            
            # Find PIDs in psscan but not in pslist
            for proc in psscan:
                pid = proc.get('pid')
                if pid and pid not in pslist_pids:
                    self._add_event(
                        timestamp=proc.get('create_time'),
                        event_type='hidden_process_detected',
                        pid=pid,
                        process_name=proc.get('name', ''),
                        description=f"HIDDEN process detected: {proc.get('name')} (DKOM)",
                        details={
                            'pid': pid,
                            'ppid': proc.get('ppid'),
                            'offset': proc.get('offset'),
                            'detection_method': 'psscan_vs_pslist'
                        }
                    )
        except Exception as e:
            logger.debug(f"Hidden process timeline extraction error: {e}")


def extract_timeline(data: Dict[str, Any]) -> List[Dict[str, Any]]:
    """
    Convenience function to extract timeline from data.
    
    Args:
        data: Dictionary containing all extracted artifacts
        
    Returns:
        List of timeline events sorted by timestamp
    """
    return TimelineExtractor.extract(data)
