from sklearn.ensemble import IsolationForest
import numpy as np
import logging

class AnomalyModule:
    """Detect suspicious transactions using ML and rule-based checks"""

    def __init__(self):
        # Example: ML model for anomaly detection
        self.model = IsolationForest(contamination=0.05)
        self.transaction_history = []  # historical features
        self.risk_threshold = 0.6

    def fit_model(self, historical_txns):
        """Fit ML model with historical transaction data"""
        self.transaction_history = historical_txns
        features = self._extract_features(historical_txns)
        if len(features) > 10:  # minimum data to train
            self.model.fit(features)
            logging.info("[AnomalyModule] ML model trained.")

    def detect(self, transaction):
        """Detect anomaly in a new transaction"""
        feature = self._extract_feature(transaction)
        # ML prediction: -1 is anomaly, 1 is normal
        ml_result = self.model.predict([feature])[0] if len(self.transaction_history) > 10 else 1

        # Rule-based checks
        rule_risk = self._rule_based_risk(transaction)

        # Combine ML + rule-based risk
        combined_risk = max(ml_result == -1, rule_risk)
        transaction['risk_score'] = combined_risk
        return combined_risk >= self.risk_threshold

    def _extract_features(self, transactions):
        """Convert transactions into numerical features for ML"""
        features = []
        for txn in transactions:
            amt = txn['amount']
            # Time-based feature: seconds since epoch modulo day
            time_feature = txn['timestamp'] % (24*60*60)
            features.append([amt, time_feature])
        return np.array(features)

    def _extract_feature(self, txn):
        """Single transaction features"""
        amt = txn['amount']
        time_feature = txn['timestamp'] % (24*60*60)
        return [amt, time_feature]

    def _rule_based_risk(self, txn):
        """Simple heuristic rules for anomaly"""
        if txn['amount'] > 10000:  # large transaction
            return 1.0
        if txn['from_account'].startswith('suspicious'):
            return 1.0
        return 0.0

    def add_to_history(self, transaction):
        """Add transaction to history for retraining"""
        self.transaction_history.append(transaction)
