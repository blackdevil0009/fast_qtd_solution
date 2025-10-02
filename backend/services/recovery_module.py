import json
import time
import hashlib
import hmac
import secrets
from typing import Dict, List, Optional, Set, Tuple
from dataclasses import dataclass
from enum import Enum
from collections import deque, defaultdict
import threading
from concurrent.futures import ThreadPoolExecutor
import base64
from cryptography.fernet import Fernet
import logging
from sklearn.tree import DecisionTreeRegressor
import numpy as np

# ==================== LOGGING CONFIG ====================
logging.basicConfig(level=logging.INFO, format='[%(levelname)s] %(message)s')

# ==================== CUSTOM EXCEPTIONS ====================
class SecurityError(Exception):
    pass

# ==================== SECURITY CONFIGURATION ====================
class SecurityLevel(Enum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

class RecoveryStatus(Enum):
    PENDING = "PENDING"
    IN_PROGRESS = "IN_PROGRESS"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    ROLLED_BACK = "ROLLED_BACK"

# ==================== IMMUTABLE DATA STRUCTURES ====================
@dataclass(frozen=True)
class SecureTransactionNode:
    transaction_id: str
    amount: float
    from_account: str
    to_account: str
    timestamp: float
    currency: str
    transaction_hash: str

    def verify_integrity(self) -> bool:
        data = f"{self.transaction_id}{self.amount}{self.from_account}{self.to_account}{self.timestamp}{self.currency}"
        computed_hash = hashlib.sha256(data.encode()).hexdigest()
        return hmac.compare_digest(computed_hash, self.transaction_hash)

@dataclass(frozen=True)
class RecoveryPath:
    path_id: str
    transactions: Tuple[SecureTransactionNode, ...]
    total_amount: float
    risk_score: float
    depth: int

@dataclass
class RecoveryAction:
    recovery_id: str
    paths: List[RecoveryPath]
    authorized_by: str
    authorization_level: SecurityLevel
    timestamp: float
    status: RecoveryStatus
    te_signature: Optional[str] = None
    audit_log: List[Dict] = None

    def __post_init__(self):
        if self.audit_log is None:
            self.audit_log = []

# ==================== TEE-BASED SECURITY ====================
class TEESecurityModule:
    def __init__(self):
        self.signing_key = secrets.token_bytes(32)
        self.encryption_key = Fernet.generate_key()
        self.fernet = Fernet(self.encryption_key)

    def sign_recovery_action(self, recovery_data: Dict) -> str:
        message = json.dumps(recovery_data, sort_keys=True).encode()
        signature = hmac.new(self.signing_key, message, hashlib.sha256).digest()
        return base64.b64encode(signature).decode()

    def verify_signature(self, recovery_data: Dict, signature: str) -> bool:
        try:
            expected = self.sign_recovery_action(recovery_data)
            return hmac.compare_digest(expected, signature)
        except Exception:
            return False

    def encrypt_sensitive_data(self, data: str) -> str:
        return self.fernet.encrypt(data.encode()).decode()

    def decrypt_sensitive_data(self, encrypted_data: str) -> str:
        return self.fernet.decrypt(encrypted_data.encode()).decode()

# ==================== AUTHORIZATION MANAGER ====================
class AuthorizationManager:
    def __init__(self, tee_module: TEESecurityModule):
        self.tee = tee_module
        self.pending_authorizations = {}
        self.authorization_timeout = 300  # seconds

    def require_step_up_auth(self, recovery_action: RecoveryAction,
                             required_factors: List[str] = None) -> Dict:
        if required_factors is None:
            required_factors = ["OTP", "BIOMETRIC", "FIDO"]

        auth_id = secrets.token_urlsafe(16)
        challenge = self._generate_auth_challenge(recovery_action, required_factors)

        self.pending_authorizations[auth_id] = {
            'recovery_action': recovery_action,
            'challenge': challenge,
            'timestamp': time.time(),
            'verified_factors': set(),
            'required_factors': set(required_factors)
        }

        return {'auth_id': auth_id, 'challenge': challenge,
                'required_factors': required_factors,
                'timeout_seconds': self.authorization_timeout}

    def verify_authorization_factor(self, auth_id: str, factor: str, proof: str) -> bool:
        if auth_id not in self.pending_authorizations:
            return False
        auth_data = self.pending_authorizations[auth_id]
        if time.time() - auth_data['timestamp'] > self.authorization_timeout:
            del self.pending_authorizations[auth_id]
            return False
        # Simple verification
        if factor == "OTP" and len(proof) == 6 and proof.isdigit():
            auth_data['verified_factors'].add(factor)
            return True
        elif factor == "BIOMETRIC" and proof == "biometric_verified":
            auth_data['verified_factors'].add(factor)
            return True
        elif factor == "FIDO" and proof.startswith("fido_"):
            auth_data['verified_factors'].add(factor)
            return True
        return False

    def is_fully_authorized(self, auth_id: str) -> bool:
        if auth_id not in self.pending_authorizations:
            return False
        auth_data = self.pending_authorizations[auth_id]
        return auth_data['verified_factors'] == auth_data['required_factors']

    def _generate_auth_challenge(self, recovery_action: RecoveryAction,
                                 factors: List[str]) -> str:
        data = {'recovery_id': recovery_action.recovery_id,
                'total_amount': sum(path.total_amount for path in recovery_action.paths),
                'timestamp': time.time(),
                'factors': factors}
        return self.tee.encrypt_sensitive_data(json.dumps(data))

# ==================== ML-BASED RISK SCORER ====================
class RiskScorer:
    def __init__(self):
        self.model = DecisionTreeRegressor()
        self.trained = False

    def train(self, transaction_data: List[Dict]):
        X, y = [], []
        for txn in transaction_data:
            X.append([txn['amount'], len(txn['from_account']), len(txn['to_account']),
                      int(txn['timestamp'] % 86400)])
            y.append(min(1.0, txn['amount']/10000))
        if X:
            self.model.fit(np.array(X), np.array(y))
            self.trained = True

    def predict(self, transaction: Dict) -> float:
        if not self.trained:
            return min(1.0, transaction['amount']/10000)
        features = [transaction['amount'], len(transaction['from_account']),
                    len(transaction['to_account']), int(transaction['timestamp'] % 86400)]
        return float(self.model.predict([features])[0])

# ==================== SECURE BFS RECOVERY ENGINE ====================
class SecureBFSRecoveryEngine:
    def __init__(self, tee_module: TEESecurityModule, auth_manager: AuthorizationManager):
        self.tee = tee_module
        self.auth_manager = auth_manager
        self.graph_data = defaultdict(list)
        self.frozen_accounts = set()
        self.risk_scores = defaultdict(float)
        self.max_depth = 5
        self.max_nodes = 1000
        self.time_window_days = 30
        self.min_amount_threshold = 1.0
        self._lock = threading.RLock()
        self.memoization_cache = {}
        self.risk_scorer: Optional[RiskScorer] = None

    def add_transaction(self, transaction: Dict):
        with self._lock:
            secure_node = SecureTransactionNode(
                transaction_id=transaction['transaction_id'],
                amount=transaction['amount'],
                from_account=transaction['from_account'],
                to_account=transaction['to_account'],
                timestamp=transaction['timestamp'],
                currency=transaction['currency'],
                transaction_hash=hashlib.sha256(
                    f"{transaction['transaction_id']}{transaction['amount']}{transaction['from_account']}{transaction['to_account']}{transaction['timestamp']}{transaction['currency']}".encode()
                ).hexdigest()
            )
            if not secure_node.verify_integrity():
                raise SecurityError("Transaction integrity verification failed")
            self.graph_data[transaction['from_account']].append(secure_node)

    def trace_funds_bfs(self, start_account: str, risk_threshold: float = 0.7,
                        max_depth: int = None) -> List[RecoveryPath]:
        if max_depth is None:
            max_depth = self.max_depth
        visited = set()
        return self._standard_bfs(start_account, risk_threshold, max_depth, visited)

    def _standard_bfs(self, start_account: str, risk_threshold: float,
                      max_depth: int, visited: Set) -> List[RecoveryPath]:
        queue = deque([(start_account, [], 0, 0.0)])
        paths = []
        while queue and len(visited) < self.max_nodes:
            current_account, current_path, depth, current_risk = queue.popleft()
            if current_account in visited or depth > max_depth:
                continue
            visited.add(current_account)
            for txn in self.graph_data.get(current_account, []):
                if (time.time() - txn.timestamp) > (self.time_window_days*86400):
                    continue
                if txn.amount < self.min_amount_threshold:
                    continue
                new_path = current_path + [txn]
                # Calculate risk
                if self.risk_scorer:
                    new_risk = self.risk_scorer.predict({
                        'amount': txn.amount,
                        'from_account': txn.from_account,
                        'to_account': txn.to_account,
                        'timestamp': txn.timestamp
                    })
                else:
                    new_risk = min(1.0, current_risk + self.risk_scores.get(txn.to_account, 0))
                recovery_path = RecoveryPath(
                    path_id=hashlib.sha256(
                        "".join([t.transaction_id for t in new_path]).encode()
                    ).hexdigest()[:16],
                    transactions=tuple(new_path),
                    total_amount=sum(t.amount for t in new_path),
                    risk_score=new_risk,
                    depth=depth
                )
                paths.append(recovery_path)
                if depth < max_depth:
                    queue.append((txn.to_account, new_path, depth+1, new_risk))
        return paths

# ==================== SECURE RECOVERY EXECUTOR ====================
class SecureRecoveryExecutor:
    def __init__(self, tee_module: TEESecurityModule, auth_manager: AuthorizationManager):
        self.tee = tee_module
        self.auth_manager = auth_manager
        self.recovery_actions = {}
        self.audit_log = []
        self.immutable_ledger = []

    def create_recovery_plan(self, recovery_paths: List[RecoveryPath],
                             authorized_by: str, security_level: SecurityLevel) -> RecoveryAction:
        recovery_action = RecoveryAction(
            recovery_id=secrets.token_urlsafe(16),
            paths=recovery_paths,
            authorized_by=authorized_by,
            authorization_level=security_level,
            timestamp=time.time(),
            status=RecoveryStatus.PENDING
        )
        recovery_data = self._prepare_recovery_data(recovery_action)
        recovery_action.te_signature = self.tee.sign_recovery_action(recovery_data)
        self.recovery_actions[recovery_action.recovery_id] = recovery_action
        self._log_to_immutable_ledger("RECOVERY_PLAN_CREATED", recovery_action)
        return recovery_action

    def execute_recovery(self, recovery_id: str, auth_id: Optional[str] = None) -> bool:
        if recovery_id not in self.recovery_actions:
            return False
        recovery_action = self.recovery_actions[recovery_id]
        recovery_data = self._prepare_recovery_data(recovery_action)
        if not self.tee.verify_signature(recovery_data, recovery_action.te_signature):
            logging.error("TEE signature verification failed")
            return False
        # Simulate authorization check
        if recovery_action.authorization_level in [SecurityLevel.HIGH, SecurityLevel.CRITICAL]:
            if auth_id is None or not self.auth_manager.is_fully_authorized(auth_id):
                logging.warning("Authorization not completed")
                return False
        recovery_action.status = RecoveryStatus.IN_PROGRESS
        self._log_audit(recovery_action, "RECOVERY_EXECUTION_STARTED")
        for path in recovery_action.paths:
            for txn in path.transactions:
                logging.info(f"Recovering ${txn.amount} from {txn.from_account} -> {txn.to_account}")
        recovery_action.status = RecoveryStatus.COMPLETED
        self._log_audit(recovery_action, "RECOVERY_EXECUTION_COMPLETED")
        self._log_to_immutable_ledger("RECOVERY_COMPLETED", recovery_action)
        return True

    def _prepare_recovery_data(self, recovery_action: RecoveryAction) -> Dict:
        return {
            'recovery_id': recovery_action.recovery_id,
            'paths': [
                {
                    'path_id': path.path_id,
                    'transactions': [{'transaction_id': t.transaction_id,
                                      'amount': t.amount,
                                      'from_account': t.from_account,
                                      'to_account': t.to_account}
                                     for t in path.transactions],
                    'total_amount': path.total_amount,
                    'risk_score': path.risk_score
                } for path in recovery_action.paths
            ],
            'timestamp': recovery_action.timestamp,
            'authorized_by': recovery_action.authorized_by
        }

    def _log_audit(self, recovery_action: RecoveryAction, message: str):
        entry = {'timestamp': time.time(), 'recovery_id': recovery_action.recovery_id, 'message': message}
        recovery_action.audit_log.append(entry)
        self.audit_log.append(entry)

    def _log_to_immutable_ledger(self, action: str, recovery_action: RecoveryAction):
        ledger_entry = {
            'action': action,
            'recovery_id': recovery_action.recovery_id,
            'timestamp': time.time(),
            'data_hash': hashlib.sha256(json.dumps(self._prepare_recovery_data(recovery_action)).encode()).hexdigest(),
            'previous_hash': self.immutable_ledger[-1]['current_hash'] if self.immutable_ledger else '0'
        }
        ledger_entry['current_hash'] = hashlib.sha256(json.dumps(ledger_entry).encode()).hexdigest()
        self.immutable_ledger.append(ledger_entry)

# ==================== SAMPLE USAGE ====================
if __name__ == "__main__":
    tee_module = TEESecurityModule()
    auth_manager = AuthorizationManager(tee_module)
    bfs_engine = SecureBFSRecoveryEngine(tee_module, auth_manager)
    executor = SecureRecoveryExecutor(tee_module, auth_manager)

    # Sample transactions
    sample_transactions = [
        {'transaction_id': 'txn1', 'amount': 5000, 'from_account': 'A', 'to_account': 'B',
         'timestamp': time.time(), 'currency': 'USD'},
        {'transaction_id': 'txn2', 'amount': 7000, 'from_account': 'B', 'to_account': 'C',
         'timestamp': time.time(), 'currency': 'USD'},
        {'transaction_id': 'txn3', 'amount': 12000, 'from_account': 'C', 'to_account': 'D',
         'timestamp': time.time(), 'currency': 'USD'},
    ]

    for txn in sample_transactions:
        bfs_engine.add_transaction(txn)

    # Train risk scorer
    bfs_engine.risk_scorer = RiskScorer()
    bfs_engine.risk_scorer.train(sample_transactions)

    # Trace funds
    paths = bfs_engine.trace_funds_bfs("A")

    # Create recovery plan
    recovery_action = executor.create_recovery_plan(paths, authorized_by="Admin", security_level=SecurityLevel.HIGH)

    # Request step-up auth
    auth_result = auth_manager.require_step_up_auth(recovery_action)
    auth_id = auth_result['auth_id']

    # Simulate verifying all factors
    for factor in auth_result['required_factors']:
        auth_manager.verify_authorization_factor(auth_id, factor, 'dummy_proof' if factor=="OTP" else factor.lower()+"_verified")

    # Execute recovery
    success = executor.execute_recovery(recovery_action.recovery_id, auth_id=auth_id)
    logging.info(f"Recovery execution successful: {success}")
