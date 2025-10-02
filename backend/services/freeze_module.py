import json
import time
import redis
import threading
from typing import Dict, List, Optional, Set, Tuple
from dataclasses import dataclass, asdict
from enum import Enum
from collections import defaultdict, deque
import heapq
import uuid
import logging
from contextlib import contextmanager

logging.basicConfig(level=logging.INFO)

# ==================== CORE DATA STRUCTURES ====================

class TransactionStatus(Enum):
    PENDING = "PENDING"
    SUCCESS = "SUCCESS"
    FAILED = "FAILED"

class FreezeType(Enum):
    HARD_FREEZE = "HARD_FREEZE"
    SOFT_FREEZE = "SOFT_FREEZE"
    CANARY_UNFREEZE = "CANARY_UNFREEZE"

class ChannelType(Enum):
    MOBILE = "mobile"
    WEB = "web"
    APP = "app"
    USSD = "USSD"

@dataclass
class Transaction:
    transaction_id: str
    timestamp: float
    from_account: str
    to_account: str
    amount: float
    currency: str
    ip: str
    device_fp: str
    geo: str  # "lat,long" or "country/city"
    user_id: str
    channel: ChannelType
    status: TransactionStatus
    parent_txn_id: Optional[str] = None
    metadata: Optional[Dict] = None
    balance_snapshot: Optional[Dict] = None
    routing_info: Optional[Dict] = None

@dataclass
class FreezeAction:
    freeze_id: str
    account_id: str
    freeze_type: FreezeType
    reason: str
    risk_score: float
    timestamp: float
    operator: str
    ttl_seconds: Optional[int] = None
    forensic_snapshot: Optional[Dict] = None

@dataclass
class GraphNode:
    node_id: str
    node_type: str  # "account", "device", "ip", "user"
    attributes: Dict

@dataclass
class GraphEdge:
    from_node: str
    to_node: str
    transaction_id: str
    amount: float
    timestamp: float
    currency: str
    attributes: Dict

# ==================== GRAPH TRACING ENGINE ====================

class GraphTracingEngine:
    """Advanced graph tracing for fund flow analysis"""
    
    def __init__(self, redis_client, max_depth=6, time_window_days=7, min_amount=0.01):
        self.redis = redis_client
        self.max_depth = max_depth
        self.time_window_seconds = time_window_days * 24 * 60 * 60
        self.min_amount = min_amount
        self.nodes = {}  # node_id -> GraphNode
        self.edges = defaultdict(list)  # from_node -> List[GraphEdge]
        self.reverse_edges = defaultdict(list)  # to_node -> List[GraphEdge]
        self.whitelist = set()
        
    def add_transaction(self, transaction: Transaction):
        from_node = f"account:{transaction.from_account}"
        to_node = f"account:{transaction.to_account}"
        device_node = f"device:{transaction.device_fp}"
        ip_node = f"ip:{transaction.ip}"
        user_node = f"user:{transaction.user_id}"

        self._add_node(from_node, "account", {"user_id": transaction.user_id, "last_activity": transaction.timestamp})
        self._add_node(to_node, "account", {"last_activity": transaction.timestamp})
        self._add_node(device_node, "device", {"user_id": transaction.user_id, "ip": transaction.ip})
        self._add_node(ip_node, "ip", {"geo": transaction.geo})
        self._add_node(user_node, "user", {"primary_account": transaction.from_account})

        edge = GraphEdge(
            from_node=from_node,
            to_node=to_node,
            transaction_id=transaction.transaction_id,
            amount=transaction.amount,
            timestamp=transaction.timestamp,
            currency=transaction.currency,
            attributes={"device_fp": transaction.device_fp, "ip": transaction.ip, "channel": transaction.channel.value}
        )

        self.edges[from_node].append(edge)
        self.reverse_edges[to_node].append(edge)
        self._add_relationship(from_node, device_node, "uses_device", transaction.timestamp)
        self._add_relationship(from_node, ip_node, "uses_ip", transaction.timestamp)
        self._add_relationship(from_node, user_node, "owned_by", transaction.timestamp)
    
    def _add_node(self, node_id: str, node_type: str, attributes: Dict):
        if node_id not in self.nodes:
            self.nodes[node_id] = GraphNode(node_id, node_type, attributes)
    
    def _add_relationship(self, from_node: str, to_node: str, relationship: str, timestamp: float):
        edge = GraphEdge(
            from_node=from_node,
            to_node=to_node,
            transaction_id=f"rel_{uuid.uuid4()}",
            amount=0.0,
            timestamp=timestamp,
            currency="RELATION",
            attributes={"relationship_type": relationship}
        )
        self.edges[from_node].append(edge)
        self.reverse_edges[to_node].append(edge)
    
    def bounded_bfs_tracing(self, start_account: str, max_depth: int = None, max_nodes: int = 1000) -> Set[str]:
        if max_depth is None:
            max_depth = self.max_depth
        start_node = f"account:{start_account}"
        visited = set()
        reachable_accounts = set()
        queue = deque([(start_node, 0)])
        while queue and len(visited) < max_nodes:
            current_node, depth = queue.popleft()
            if current_node in visited or depth > max_depth:
                continue
            visited.add(current_node)
            if current_node.startswith("account:"):
                reachable_accounts.add(current_node.replace("account:", ""))
            for edge in self.edges.get(current_node, []):
                if self._should_traverse_edge(edge):
                    neighbor = edge.to_node
                    if neighbor not in visited:
                        queue.append((neighbor, depth + 1))
        return reachable_accounts

    def cascade_trace_funds(self, suspect_accounts: List[str], max_depth: int = 4,
                            max_accounts_to_freeze: int = 50) -> Set[str]:
        all_reachable = set()
        for account in suspect_accounts:
            if len(all_reachable) >= max_accounts_to_freeze:
                break
            reachable = self.bounded_bfs_tracing(account, max_depth=max_depth, max_nodes=max_accounts_to_freeze - len(all_reachable))
            all_reachable.update(reachable)
        all_reachable -= set(suspect_accounts)
        all_reachable -= self.whitelist
        return all_reachable

    def _should_traverse_edge(self, edge: GraphEdge) -> bool:
        time_ok = (time.time() - edge.timestamp) <= self.time_window_seconds
        amount_ok = edge.amount >= self.min_amount
        return time_ok and amount_ok

# ==================== ACCOUNT FREEZE MANAGER ====================

class AccountFreezeManager:
    def __init__(self, redis_client, graph_engine):
        self.redis = redis_client
        self.graph_engine = graph_engine
        self.lock_timeout = 30
        self.freeze_ttl = 24 * 60 * 60
        self.audit_log = []

    def atomic_freeze_account(self, account_id: str, reason: str, risk_score: float,
                              freeze_type: FreezeType = FreezeType.HARD_FREEZE,
                              operator: str = "SYSTEM") -> bool:
        lock_key = f"lock:account:{account_id}"
        freeze_key = f"frozen:account:{account_id}"
        if self.is_account_frozen(account_id):
            logging.warning(f"Account {account_id} already frozen")
            return False
        try:
            with self._redis_lock(lock_key):
                if self.is_account_frozen(account_id):
                    return False
                freeze_action = FreezeAction(
                    freeze_id=str(uuid.uuid4()),
                    account_id=account_id,
                    freeze_type=freeze_type,
                    reason=reason,
                    risk_score=risk_score,
                    timestamp=time.time(),
                    operator=operator,
                    ttl_seconds=self.freeze_ttl,
                    forensic_snapshot={"snapshot_id": str(uuid.uuid4())}
                )
                self.redis.setex(freeze_key, self.freeze_ttl, json.dumps(asdict(freeze_action)))
                self.redis.sadd("frozen:accounts", account_id)
                self._log_freeze_audit(freeze_action)
                logging.info(f"Account {account_id} frozen successfully")
                return True
        except Exception as e:
            logging.error(f"Failed to freeze account {account_id}: {e}")
            return False

    def cascade_freeze_accounts(self, suspect_accounts: List[str], reason: str,
                                risk_score: float, max_depth: int = 3,
                                max_accounts: int = 20) -> Dict:
        results = {"successful_freezes": [], "failed_freezes": [], "total_frozen": 0}
        accounts_to_freeze = self.graph_engine.cascade_trace_funds(suspect_accounts, max_depth, max_accounts)
        for account_id in accounts_to_freeze:
            success = self.atomic_freeze_account(account_id, reason, risk_score, FreezeType.HARD_FREEZE, "CASCADE_SYSTEM")
            if success:
                results["successful_freezes"].append(account_id)
            else:
                results["failed_freezes"].append(account_id)
        results["total_frozen"] = len(results["successful_freezes"])
        return results

    def is_account_frozen(self, account_id: str) -> bool:
        return self.redis.exists(f"frozen:account:{account_id}")

    def get_frozen_accounts(self) -> List[str]:
        return list(self.redis.smembers("frozen:accounts"))

    @contextmanager
    def _redis_lock(self, lock_key: str):
        lock_acquired = self.redis.set(lock_key, "locked", nx=True, ex=self.lock_timeout)
        try:
            if not lock_acquired:
                raise Exception(f"Could not acquire lock for {lock_key}")
            yield
        finally:
            if lock_acquired:
                self.redis.delete(lock_key)

    def _log_freeze_audit(self, freeze_action: FreezeAction):
        audit_entry = {"action": "FREEZE", "freeze_id": freeze_action.freeze_id,
                       "account_id": freeze_action.account_id, "freeze_type": freeze_action.freeze_type.value,
                       "reason": freeze_action.reason, "risk_score": freeze_action.risk_score,
                       "operator": freeze_action.operator, "timestamp": freeze_action.timestamp}
        self.audit_log.append(audit_entry)
        self.redis.lpush("audit:freezes", json.dumps(audit_entry))
        self.redis.ltrim("audit:freezes", 0, 9999)

# ==================== FRAUD DETECTION ORCHESTRATOR ====================

class FraudDetectionOrchestrator:
    def __init__(self, redis_url="redis://localhost:6379"):
        self.redis = redis.Redis.from_url(redis_url, decode_responses=True)
        self.graph_engine = GraphTracingEngine(self.redis)
        self.freeze_manager = AccountFreezeManager(self.redis, self.graph_engine)
        self.high_risk_threshold = 0.7
        self.critical_risk_threshold = 0.9

    def process_transaction(self, transaction: Transaction) -> Dict:
        start_time = time.time()
        self.graph_engine.add_transaction(transaction)
        if self.freeze_manager.is_account_frozen(transaction.from_account) or \
           self.freeze_manager.is_account_frozen(transaction.to_account):
            return {"decision": "BLOCK", "reason": "Account frozen", "processing_time_ms": (time.time() - start_time) * 1000}
        risk_score = self._assess_transaction_risk(transaction)
        if risk_score >= self.critical_risk_threshold:
            self.freeze_manager.atomic_freeze_account(transaction.from_account, "Critical risk", risk_score, FreezeType.HARD_FREEZE, "RISK_ENGINE")
            self.freeze_manager.cascade_freeze_accounts([transaction.from_account], "Connected to critical risk", risk_score)
            return {"decision": "BLOCK_AND_FREEZE", "risk_score": risk_score, "reason": "Critical risk detected", "processing_time_ms": (time.time() - start_time) * 1000}
        elif risk_score >= self.high_risk_threshold:
            self.freeze_manager.atomic_freeze_account(transaction.from_account, "High risk transaction", risk_score, FreezeType.SOFT_FREEZE, "SYSTEM")
            return {"decision": "CHALLENGE_REQUIRED", "risk_score": risk_score, "processing_time_ms": (time.time() - start_time) * 1000}
        else:
            return {"decision": "ALLOW", "risk_score": risk_score, "processing_time_ms": (time.time() - start_time) * 1000}

    def _assess_transaction_risk(self, transaction: Transaction) -> float:
        score = 0.0
        if transaction.amount > 10000:
            score += 0.5
        if transaction.channel == ChannelType.USSD:
            score += 0.1
        if transaction.geo not in ["IND"]:
            score += 0.3
        return min(score, 1.0)
