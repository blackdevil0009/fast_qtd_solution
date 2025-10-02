import uuid, time, hashlib, json, asyncio, logging
from dataclasses import dataclass, asdict
from typing import List, Dict, Tuple
from enum import Enum
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.preprocessing import StandardScaler

# ==================== ENUMS ====================
class TransactionStatus(Enum):
    INITIATED = "Initiated"
    VALIDATED = "Validated"
    RISK_ASSESSED = "Risk Assessed"
    AUTHORIZED = "Authorized"
    PROCESSED = "Processed"
    FROZEN = "Frozen"
    FAILED = "Failed"

class RiskLevel(Enum):
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"
    CRITICAL = "Critical"

class AuthLevel(Enum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

# ==================== DATACLASSES ====================
@dataclass
class UPITransaction:
    transaction_id: str
    payer_vpa: str
    payer_account: str
    payee_vpa: str
    payee_account: str
    amount: float
    currency: str
    device_id: str
    device_fingerprint: str
    ip_address: str
    geo_location: str
    channel: str
    timestamp: float
    status: TransactionStatus = TransactionStatus.INITIATED

@dataclass
class RiskAssessment:
    risk_score: float
    risk_level: RiskLevel
    triggers: List[str]
    ml_score: float
    rule_score: float
    requires_step_up: bool
    recommended_auth_level: AuthLevel

@dataclass
class TransactionLedger:
    ledger_id: str
    transaction_id: str
    previous_hash: str
    current_hash: str
    timestamp: float
    data: Dict
    tee_signature: str

# ==================== UTILITY CLASSES ====================
class CryptoManager:
    @staticmethod
    def generate_ledger_hash(previous_hash: str, transaction_data: dict) -> str:
        # Convert enums to strings for JSON serialization
        def serialize(obj):
            if isinstance(obj, Enum):
                return obj.value
            return str(obj)
        data_string = previous_hash + json.dumps(transaction_data, sort_keys=True, default=serialize)
        return hashlib.sha256(data_string.encode()).hexdigest()

class TEESecurityModule:
    def sign_transaction(self, data: dict) -> str:
        def serialize(obj):
            if isinstance(obj, Enum):
                return obj.value
            return str(obj)
        return hashlib.sha256(json.dumps(data, sort_keys=True, default=serialize).encode()).hexdigest()

# ==================== VALIDATOR ====================
class TransactionValidator:
    def validate_transaction(self, transaction: UPITransaction) -> Tuple[bool, List[str]]:
        errors = []
        if transaction.amount <= 0:
            errors.append("Amount must be greater than 0")
        if not transaction.payer_vpa or not transaction.payee_vpa:
            errors.append("VPA missing")
        return (len(errors) == 0, errors)

# ==================== ML RISK ENGINE ====================
class MLRiskEngine:
    def __init__(self):
        self.rf_model = RandomForestClassifier(n_estimators=50, random_state=42)
        self.if_model = IsolationForest(contamination=0.05, random_state=42)
        self.features: List[List[float]] = []
        self.labels: List[int] = []
        self.scaler = StandardScaler()
        self.trained = False

    def extract_features(self, transaction: UPITransaction) -> List[float]:
        device_hash = int(hashlib.sha256(transaction.device_id.encode()).hexdigest(), 16) % 10000
        geo_hash = int(hashlib.sha256(transaction.geo_location.encode()).hexdigest(), 16) % 10000
        channel_map = {'mobile_app': 1, 'web': 2, 'atm': 3, 'ussd': 4}
        channel_val = channel_map.get(transaction.channel, 0)
        return [transaction.amount, device_hash, geo_hash, channel_val]

    def assess_risk(self, transaction: UPITransaction) -> RiskAssessment:
        features = self.extract_features(transaction)
        features_scaled = self.scaler.transform([features]) if self.trained else [features]

        rule_score = min(transaction.amount / 50000, 1.0)
        triggers = ["High amount"] if transaction.amount > 20000 else []

        ml_score = 0.0
        if self.trained:
            ml_score = 1 - self.rf_model.predict_proba(features_scaled)[0][0]
            anomaly = self.if_model.decision_function(features_scaled)[0]
            ml_score = (ml_score + (1 - anomaly)) / 2
        combined_score = 0.6 * ml_score + 0.4 * rule_score

        if combined_score < 0.3:
            risk_level = RiskLevel.LOW
            recommended_auth = AuthLevel.LOW
        elif combined_score < 0.6:
            risk_level = RiskLevel.MEDIUM
            recommended_auth = AuthLevel.MEDIUM
        elif combined_score < 0.8:
            risk_level = RiskLevel.HIGH
            recommended_auth = AuthLevel.HIGH
        else:
            risk_level = RiskLevel.CRITICAL
            recommended_auth = AuthLevel.CRITICAL

        requires_step_up = recommended_auth.value > 2
        return RiskAssessment(
            risk_score=combined_score,
            risk_level=risk_level,
            triggers=triggers,
            ml_score=ml_score,
            rule_score=rule_score,
            requires_step_up=requires_step_up,
            recommended_auth_level=recommended_auth
        )

    def update_model(self, features: List[List[float]], labels: List[int]):
        self.features.extend(features)
        self.labels.extend(labels)
        if len(self.labels) >= 10:
            X_scaled = self.scaler.fit_transform(self.features)
            self.rf_model.fit(X_scaled, self.labels)
            self.if_model.fit(X_scaled)
            self.trained = True

# ==================== STREAMING ML UPDATER ====================
class StreamingMLUpdater:
    def __init__(self, ml_engine: MLRiskEngine):
        self.ml_engine = ml_engine
        self.buffer: List[Tuple[List[float], int]] = []

    def add_transaction(self, transaction: UPITransaction, is_fraud: int):
        features = self.ml_engine.extract_features(transaction)
        self.buffer.append((features, is_fraud))
        if len(self.buffer) >= 5:
            feats, labels = zip(*self.buffer)
            self.ml_engine.update_model(list(feats), list(labels))
            self.buffer.clear()

# ==================== AUTHORIZATION MANAGER ====================
class AuthorizationManager:
    def authorize(self, transaction: UPITransaction, risk_assessment: RiskAssessment) -> bool:
        if risk_assessment.risk_level in [RiskLevel.HIGH, RiskLevel.CRITICAL]:
            logging.warning(f"Transaction {transaction.transaction_id} requires step-up auth.")
            return False
        return True

# ==================== IMMUTABLE LEDGER ====================
class ImmutableLedger:
    def __init__(self):
        self.chain: List[TransactionLedger] = []
        self.tee = TEESecurityModule()

    def add_transaction(self, transaction: UPITransaction):
        previous_hash = self.chain[-1].current_hash if self.chain else "0"*64
        data_dict = asdict(transaction)
        current_hash = CryptoManager.generate_ledger_hash(previous_hash, data_dict)
        signature = self.tee.sign_transaction(data_dict)
        ledger_entry = TransactionLedger(
            ledger_id=str(uuid.uuid4()),
            transaction_id=transaction.transaction_id,
            previous_hash=previous_hash,
            current_hash=current_hash,
            timestamp=time.time(),
            data=data_dict,
            tee_signature=signature
        )
        self.chain.append(ledger_entry)
        return ledger_entry

# ==================== RECOVERY ENGINE (SIMULATED) ====================
class SecureBFSRecoveryEngine:
    async def trace_and_recover_funds(self, accounts: List[str], risk_score: float):
        await asyncio.sleep(0.5)
        return {'status': 'Recovery Attempted', 'accounts': accounts, 'risk_score': risk_score}

# ==================== TRANSACTION PROCESSOR ====================
class UPITransactionProcessor:
    def __init__(self):
        self.validator = TransactionValidator()
        self.ml_engine = MLRiskEngine()
        self.streaming_updater = StreamingMLUpdater(self.ml_engine)
        self.auth_manager = AuthorizationManager()
        self.ledger = ImmutableLedger()
        self.recovery_engine = SecureBFSRecoveryEngine()

    async def process_transaction(self, transaction_dict: Dict) -> Dict:
        transaction = UPITransaction(
            transaction_id=str(uuid.uuid4()),
            timestamp=time.time(),
            status=TransactionStatus.INITIATED,
            **transaction_dict
        )

        valid, errors = self.validator.validate_transaction(transaction)
        if not valid:
            transaction.status = TransactionStatus.FAILED
            return {'status': 'FAILED', 'errors': errors}

        transaction.status = TransactionStatus.VALIDATED
        risk_assessment = self.ml_engine.assess_risk(transaction)
        transaction.status = TransactionStatus.RISK_ASSESSED
        authorized = self.auth_manager.authorize(transaction, risk_assessment)
        transaction.status = TransactionStatus.AUTHORIZED if authorized else TransactionStatus.FROZEN
        ledger_entry = self.ledger.add_transaction(transaction)
        transaction.status = TransactionStatus.PROCESSED if authorized else TransactionStatus.FROZEN
        is_fraud = 1 if risk_assessment.risk_level in [RiskLevel.HIGH, RiskLevel.CRITICAL] else 0
        self.streaming_updater.add_transaction(transaction, is_fraud)
        recovery_result = None
        if risk_assessment.risk_level in [RiskLevel.HIGH, RiskLevel.CRITICAL]:
            recovery_result = await self.recovery_engine.trace_and_recover_funds(
                [transaction.payer_vpa, transaction.payee_vpa],
                risk_assessment.risk_score
            )
        return {
            'transaction_id': transaction.transaction_id,
            'status': transaction.status.value,
            'risk_score': risk_assessment.risk_score,
            'risk_level': risk_assessment.risk_level.value,
            'requires_step_up_auth': risk_assessment.requires_step_up,
            'ledger_entry_id': ledger_entry.ledger_id,
            'recovery_result': recovery_result
        }

# ==================== DEMO ====================
async def main_demo():
    processor = UPITransactionProcessor()
    sample_transaction = {
        'payer_vpa': 'user123@okicici',
        'payer_account': '1234567890',
        'payee_vpa': 'merchant456@oksbi',
        'payee_account': '9876543210',
        'amount': 25000.0,
        'currency': 'INR',
        'device_id': 'device_abc123',
        'device_fingerprint': 'fp_xyz789',
        'ip_address': '192.168.1.100',
        'geo_location': '19.0760,72.8777',
        'channel': 'mobile_app'
    }
    result = await processor.process_transaction(sample_transaction)
    print(json.dumps(result, indent=4))

if __name__ == "__main__":
    asyncio.run(main_demo())
