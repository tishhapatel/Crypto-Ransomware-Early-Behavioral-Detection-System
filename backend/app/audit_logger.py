import json
import logging
from datetime import datetime
from typing import Dict, Any, Optional

logger = logging.getLogger("audit")
logger.setLevel(logging.INFO)

# In production, this would go to a dedicated WORM (Write-Once-Read-Many) storage or Elasticsearch
audit_handler = logging.FileHandler("audit.log")
audit_handler.setFormatter(logging.Formatter('%(message)s'))
logger.addHandler(audit_handler)

class AuditLogger:
    """
    Enterprise SRE Hardening: Compliance & Security Governance
    Immutable audit logging for GDPR compliance, tenant actions, and RBAC visibility.
    """
    
    @staticmethod
    def log_action(
        user: str, 
        role: str, 
        action: str, 
        resource_id: Optional[str] = None, 
        tenant_id: str = "default",
        details: Optional[Dict[str, Any]] = None,
        status: str = "SUCCESS"
    ):
        """
        Record a structured JSON audit event.
        - user: username or service account
        - role: RBAC role (e.g., ADMIN, SOC_L1, SYSTEM)
        - action: The attempted operation
        - resource_id: Target entity
        - tenant_id: Multi-tenant isolation context
        - details: Additional context (old_value, new_value)
        - status: SUCCESS, DENIED, FAILED
        """
        event = {
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "user": user,
            "role": role,
            "tenant_id": tenant_id,
            "action": action,
            "resource_id": resource_id,
            "status": status,
            "details": details or {}
        }
        
        # In a real environment, encrypt standard fields at rest
        logger.info(json.dumps(event))

audit_logger = AuditLogger()
