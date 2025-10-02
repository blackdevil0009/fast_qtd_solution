import json
import time
import hashlib
import numpy as np
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass
from enum import Enum
from collections import defaultdict, deque
import secrets
import hmac
import base64
from bloom_filter import BloomFilter

# ==================== ENUMS & DATA STRUCTURES ====================

class RiskLevel(Enum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

class TransactionType(Enum):
    LOGIN = "login"
    PAYMENT = "payment"
    TRANSFER = "transfer"
    PASSWORD_RESET = "password_reset"

@dataclass
class Transaction:
    transaction_id: str
    user_id: str
    amount: float
    currency: str
    timestamp: float
    device_fingerprint: str
    ip_address: str
    geo_location: str
    user_agent: str
    transaction_type: TransactionType
    recipient_account: Optional[str] = None

@dataclass
class RiskAssessment:
    risk_score: float
    risk_level: RiskLevel
    triggers: List[str]
    recommendation: str
    requires_step_up: bool

# ==================== ACCOUNT MANAGEMENT ====================

class AccountManager:
    """Manage user accounts and automatic freeze"""
    
    def __init__(self):
        self.frozen_accounts = set()
    
    def freeze_account(self, user_id: str):
        self.frozen_accounts.add(user_id)
        print(f"[ALERT] Account {user_id} automatically frozen due to critical risk!")
    
    def unfreeze_account(self, user_id: str):
        self.frozen_accounts.discard(user_id)
    
    def is_frozen(self, user_id: str) -> bool:
        return user_id in self.frozen_accounts

# ==================== FAST RISK ENGINE ====================

class TransactionVelocityTracker:
    """Streaming algorithm for transaction velocity"""
    
    def __init__(self, window_minutes=5, max_transactions=10):
        self.window_minutes = window_minutes
        self.max_transactions = max_transactions
        self.user_transactions = defaultdict(lambda: deque(maxlen=max_transactions*2))
    
    def check_velocity(self, transaction: Transaction) -> float:
        current_time = transaction.timestamp
        user_key = f"{transaction.user_id}_{transaction.transaction_type}"
        
        transactions = self.user_transactions[user_key]
        while transactions and current_time - transactions[0] > self.window_minutes * 60:
            transactions.popleft()
        transactions.append(current_time)
        
        transaction_count = len(transactions)
        if transaction_count > self.max_transactions:
            excess_ratio = (transaction_count - self.max_transactions) / self.max_transactions
            return min(0.7, excess_ratio * 0.5)
        return 0.0

class GeoRuleEngine:
    """Geolocation risk assessment"""
    
    def __init__(self):
        self.suspicious_countries = {"CN", "RU", "KP", "IR", "SY"}
        self.user_base_locations = {}
    
    def assess_geo_risk(self, transaction: Transaction) -> float:
        risk = 0.0
        country = self._extract_country(transaction.geo_location)
        if country in self.suspicious_countries:
            risk += 0.3
        base_location = self.user_base_locations.get(transaction.user_id)
        if base_location and base_location != country:
            risk += 0.2
        return risk
    
    def _extract_country(self, geo_location: str) -> str:
        return geo_location.split(",")[-1].strip() if "," in geo_location else geo_location

class LightweightMLModel:
    """Lightweight ML for risk prediction"""
    
    def __init__(self):
        self.feature_size = 20
    
    def predict(self, transaction: Transaction) -> float:
        # Placeholder heuristic ML
        risk = 0.0
        if transaction.amount > 10000:
            risk += 0.2
        if "mobile" not in transaction.user_agent.lower():
            risk += 0.1
        return min(0.3, risk)

class FastRiskEngine:
    
    def __init__(self):
        self.ip_blacklist = BloomFilter(max_elements=1000000, error_rate=0.01)
        self.device_blacklist = BloomFilter(max_elements=500000, error_rate=0.01)
        self.velocity_tracker = TransactionVelocityTracker()
        self.geo_rules = GeoRuleEngine()
        self.lightweight_model = LightweightMLModel()
        self.amount_thresholds = {
            TransactionType.TRANSFER: 1000.0,
            TransactionType.PAYMENT: 5000.0,
            TransactionType.LOGIN: 0.0
        }
        
    def assess_risk(self, transaction: Transaction) -> RiskAssessment:
        triggers = []
        risk_score = 0.0
        
        if transaction.ip_address in self.ip_blacklist:
            triggers.append("IP in blacklist")
            risk_score += 0.4
        if transaction.device_fingerprint in self.device_blacklist:
            triggers.append("Device in blacklist")
            risk_score += 0.5
        
        velocity_risk = self.velocity_tracker.check_velocity(transaction)
        if velocity_risk > 0.3:
            triggers.append(f"High transaction velocity: {velocity_risk:.2f}")
            risk_score += velocity_risk
        
        geo_risk = self.geo_rules.assess_geo_risk(transaction)
        if geo_risk > 0:
            triggers.append(f"Geolocation risk: {geo_risk:.2f}")
            risk_score += geo_risk
        
        threshold = self.amount_thresholds.get(transaction.transaction_type, 0.0)
        if transaction.amount > threshold:
            triggers.append(f"Amount exceeds threshold: {transaction.amount} > {threshold}")
            risk_score += 0.3
        
        ml_risk = self.lightweight_model.predict(transaction)
        risk_score += ml_risk
        
        risk_score = min(1.0, risk_score)
        risk_level, requires_step_up = self._calculate_risk_level(risk_score, triggers)
        recommendation = self._generate_recommendation(risk_level, triggers)
        
        return RiskAssessment(risk_score, risk_level, triggers, recommendation, requires_step_up)
    
    def _calculate_risk_level(self, risk_score: float, triggers: List[str]) -> Tuple[RiskLevel, bool]:
        if risk_score >= 0.8:
            return RiskLevel.CRITICAL, True
        elif risk_score >= 0.6:
            return RiskLevel.HIGH, True
        elif risk_score >= 0.4:
            return RiskLevel.MEDIUM, len(triggers) > 2
        else:
            return RiskLevel.LOW, False
    
    def _generate_recommendation(self, risk_level: RiskLevel, triggers: List[str]) -> str:
        if risk_level == RiskLevel.CRITICAL:
            return "BLOCK: Critical risk detected"
        elif risk_level == RiskLevel.HIGH:
            return "REQUIRE STEP-UP AUTH + MANUAL REVIEW"
        elif risk_level == RiskLevel.MEDIUM:
            return "REQUIRE STEP-UP AUTH"
        else:
            return "ALLOW: Low risk"

# ==================== GRAPH-BASED FRAUD DETECTION ====================

class FraudGraphEngine:
    
    def __init__(self):
        self.graph = {}
        self.node_attributes = {}
        self.max_depth = 3
    
    def add_transaction(self, transaction: Transaction):
        user_node = f"user:{transaction.user_id}"
        device_node = f"device:{transaction.device_fingerprint}"
        ip_node = f"ip:{transaction.ip_address}"
        for node in [user_node, device_node, ip_node]:
            if node not in self.graph:
                self.graph[node] = []
        timestamp = transaction.timestamp
        self._add_edge(user_node, device_node, timestamp, transaction.transaction_id)
        self._add_edge(user_node, ip_node, timestamp, transaction.transaction_id)
        self._add_edge(device_node, ip_node, timestamp, transaction.transaction_id)
        if transaction.recipient_account:
            recipient_node = f"account:{transaction.recipient_account}"
            if recipient_node not in self.graph:
                self.graph[recipient_node] = []
            self._add_edge(user_node, recipient_node, timestamp, transaction.transaction_id)
    
    def _add_edge(self, node1: str, node2: str, timestamp: float, transaction_id: str):
        edge_data = {'timestamp': timestamp, 'transaction_id': transaction_id, 'weight': 1}
        self.graph[node1].append((node2, edge_data))
        self.graph[node2].append((node1, edge_data))
    
    def calculate_network_risk(self, user_id: str) -> float:
        user_node = f"user:{user_id}"
        if user_node not in self.graph:
            return 0.0
        suspicious_count = 0
        total_connections = len(self.graph[user_node])
        for neighbor, _ in self.graph[user_node]:
            if any(pattern in neighbor for pattern in ['device:', 'ip:']):
                suspicious_count += 1
        if total_connections == 0:
            return 0.0
        return min(1.0, suspicious_count / total_connections * 2)

# ==================== DEVICE & OTP ====================

class DeviceAttestationService:
    
    def verify_device_integrity(self, device_fingerprint: str, attestation_data: Dict) -> Tuple[bool, List[str]]:
        issues = []
        if attestation_data.get('is_rooted', False):
            issues.append("Rooted/jailbroken device detected")
        if attestation_data.get('is_emulator', False):
            issues.append("Emulator environment detected")
        if not attestation_data.get('app_signature_valid', True):
            issues.append("App integrity verification failed")
        if attestation_data.get('has_overlays', False):
            issues.append("Suspicious overlay activity detected")
        return len(issues) == 0, issues

class OTPSecurityService:
    
    def __init__(self):
        self.otp_store = {}
    
    def generate_secure_otp(self, user_id: str, transaction_data: Dict) -> Tuple[str, str]:
        transaction_hash = hashlib.sha256(json.dumps(transaction_data, sort_keys=True).encode()).hexdigest()
        otp = secrets.randbelow(1000000)
        otp_str = str(otp).zfill(6)
        otp_key = f"{user_id}:{transaction_hash}"
        self.otp_store[otp_key] = {'otp': otp_str, 'timestamp': time.time(), 'used': False, 'transaction_data': transaction_data}
        return otp_str, transaction_hash
    
    def verify_otp(self, user_id: str, otp: str, transaction_hash: str, transaction_data: Dict) -> bool:
        otp_key = f"{user_id}:{transaction_hash}"
        if otp_key not in self.otp_store:
            return False
        otp_record = self.otp_store[otp_key]
        if otp_record['used'] or time.time() - otp_record['timestamp'] > 300:
            return False
        if hashlib.sha256(json.dumps(transaction_data, sort_keys=True).encode()).hexdigest() != transaction_hash:
            return False
        if otp_record['otp'] != otp:
            return False
        otp_record['used'] = True
        return True

# ==================== URL SECURITY ====================

class URLClassifier:
    def classify(self, url: str) -> float:
        risk = 0.0
        if 'new-domain' in url:
            risk += 0.3
        if self._high_entropy(url):
            risk += 0.2
        return min(1.0, risk)
    
    def _high_entropy(self, url: str) -> bool:
        import math
        from collections import Counter
        if len(url) < 10: return False
        prob = [float(c)/len(url) for c in Counter(url).values()]
        entropy = -sum(p*math.log(p)/math.log(2.0) for p in prob)
        return entropy > 4.0

class URLSecurityService:
    def __init__(self):
        self.url_blacklist = BloomFilter(max_elements=500000, error_rate=0.01)
        self.ml_classifier = URLClassifier()
    
    def analyze_url(self, url: str) -> Dict:
        reasons = []
        risk_score = 0.0
        if url in self.url_blacklist:
            reasons.append("URL in blacklist")
            risk_score += 0.8
        lexical_risk = self._lexical_analysis(url)
        if lexical_risk > 0.3:
            reasons.append("Suspicious URL structure")
            risk_score += lexical_risk
        ml_risk = self.ml_classifier.classify(url)
        if ml_risk > 0.5:
            reasons.append("ML classification: high risk")
            risk_score += ml_risk
        return {'is_safe': risk_score < 0.6, 'risk_score': risk_score, 'reasons': reasons, 'recommendation': 'BLOCK' if risk_score >= 0.6 else 'ALLOW'}
    
    def _lexical_analysis(self, url: str) -> float:
        risk = 0.0
        suspicious_patterns = ['login','verify','account','secure','banking','ip-login','ssh','admin']
        for pattern in suspicious_patterns:
            if pattern in url.lower(): risk += 0.1
        if len(url) > 100: risk += 0.2
        if url.count('.') > 3: risk += 0.1
        return min(0.5, risk)

# ==================== MAIN FRAUD SYSTEM ====================

class FraudDetectionSystem:
    
    def __init__(self):
        self.fast_engine = FastRiskEngine()
        self.graph_engine = FraudGraphEngine()
        self.device_attestation = DeviceAttestationService()
        self.otp_service = OTPSecurityService()
        self.url_security = URLSecurityService()
        self.account_manager = AccountManager()
        
        self.high_risk_threshold = 0.6
        self.critical_risk_threshold = 0.8
    
    def process_transaction(self, transaction: Transaction, device_attestation_data: Dict) -> Dict:
        start_time = time.time()
        
        # Check frozen account
        if self.account_manager.is_frozen(transaction.user_id):
            return {'decision':'BLOCK','risk_level':RiskLevel.CRITICAL,'reasons':['Account frozen due to critical risk'],'processing_time_ms':(time.time()-start_time)*1000,'requires_step_up':False,'recommendation':'BLOCK: Account frozen'}
        
        # Device integrity
        device_ok, device_issues = self.device_attestation.verify_device_integrity(transaction.device_fingerprint, device_attestation_data)
        if not device_ok:
            return {'decision':'BLOCK','risk_level':RiskLevel.CRITICAL,'reasons':device_issues,'processing_time_ms':(time.time()-start_time)*1000,'requires_step_up':False,'recommendation':'BLOCK: Device integrity failed'}
        
        # Fast risk assessment
        risk_assessment = self.fast_engine.assess_risk(transaction)
        
        # Graph-based network risk
        if risk_assessment.risk_score >= self.high_risk_threshold:
            network_risk = self.graph_engine.calculate_network_risk(transaction.user_id)
            risk_assessment.risk_score = max(risk_assessment.risk_score, network_risk)
            if risk_assessment.risk_score >= self.critical_risk_threshold:
                risk_assessment.risk_level = RiskLevel.CRITICAL
                risk_assessment.requires_step_up = True
                self.account_manager.freeze_account(transaction.user_id)
        
        self.graph_engine.add_transaction(transaction)
        processing_time = (time.time()-start_time)*1000
        
        return {
            'decision':'ALLOW' if risk_assessment.risk_level!=RiskLevel.CRITICAL else 'REVIEW',
            'risk_score':risk_assessment.risk_score,
            'risk_level':risk_assessment.risk_level,
            'triggers':risk_assessment.triggers,
            'processing_time_ms':processing_time,
            'requires_step_up':risk_assessment.requires_step_up,
            'recommendation':risk_assessment.recommendation
        }
    
    def generate_secure_otp(self, user_id: str, transaction_data: Dict) -> Tuple[str,str]:
        return self.otp_service.generate_secure_otp(user_id, transaction_data)
    
    def verify_secure_otp(self, user_id: str, otp: str, transaction_hash: str, transaction_data: Dict) -> bool:
        return self.otp_service.verify_otp(user_id, otp, transaction_hash, transaction_data)
    
    def analyze_url_security(self, url: str) -> Dict:
        return self.url_security.analyze_url(url)

# ==================== USAGE EXAMPLE ====================

def main():
    fraud_system = FraudDetectionSystem()
    
    transaction = Transaction(
        transaction_id="txn_123",
        user_id="user_001",
        amount=12000.0,
        currency="USD",
        timestamp=time.time(),
        device_fingerprint="device_fp_abc",
        ip_address="192.168.1.100",
        geo_location="US,New York",
        user_agent="Mozilla/5.0 (Android; Mobile)",
        transaction_type=TransactionType.TRANSFER,
        recipient_account="recipient_456"
    )
    
    device_attestation = {'is_rooted':False,'is_emulator':False,'app_signature_valid':True,'has_overlays':False}
    
    result = fraud_system.process_transaction(transaction, device_attestation)
    
    print("=== TRANSACTION RESULT ===")
    print(result)
    
    otp, txn_hash = fraud_system.generate_secure_otp("user_001", {'amount':12000,'recipient':'recipient_456'})
    print(f"Generated OTP: {otp}, Transaction Hash: {txn_hash}")
    
    is_valid = fraud_system.verify_secure_otp("user_001", otp, txn_hash, {'amount':12000,'recipient':'recipient_456'})
    print("OTP Verification:", "SUCCESS" if is_valid else "FAILED")
    
    url_result = fraud_system.analyze_url_security("https://suspicious-banking-login.com")
    print("URL Security Analysis:", url_result)

if __name__=="__main__":
    main()
