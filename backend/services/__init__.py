# init.py
import asyncio
from transaction_core import (
    UPITransactionProcessor,
    TEESecurityModule,
    MLRiskEngine,
    TransactionValidator,
    GraphNeuralNetwork,
    AuthorizationManager,
    ImmutableLedger
)

# ==================== INITIALIZATION MODULE ====================

class InitModule:
    """Initializes all transaction processing components"""

    def __init__(self):
        # Initialize TEE module
        self.tee_module = TEESecurityModule()

        # Initialize core components
        self.validator = TransactionValidator()
        self.ml_engine = MLRiskEngine()
        self.gnn = GraphNeuralNetwork()
        self.auth_manager = AuthorizationManager(self.tee_module)
        self.ledger = ImmutableLedger(self.tee_module)

        # Initialize ML models
        self.ml_engine.initialize_models()

        # Transaction processor
        self.processor = UPITransactionProcessor()
        self.processor.tee_module = self.tee_module
        self.processor.validator = self.validator
        self.processor.ml_engine = self.ml_engine
        self.processor.gnn = self.gnn
        self.processor.auth_manager = self.auth_manager
        self.processor.ledger = self.ledger

    def get_processor(self) -> UPITransactionProcessor:
        """Return the fully initialized transaction processor"""
        return self.processor

# ==================== USAGE ====================

if __name__ == "__main__":
    init_module = InitModule()
    processor = init_module.get_processor()
    print("UPI Transaction Processor initialized successfully!")
