"""
ML Inference Server for AegisForge NGFW
Supports: Mock mode, Pickle models, and ONNX Runtime
"""

import os
import time
import json
import logging
import threading
from queue import Queue
from typing import List, Dict, Tuple
from dataclasses import dataclass

import numpy as np
from flask import Flask, request, jsonify
from flask_cors import CORS

# Optional imports
try:
    import onnxruntime as ort
    HAS_ONNX = True
except ImportError:
    HAS_ONNX = False
    logging.warning("ONNX Runtime not available")

try:
    import pickle
    HAS_PICKLE = True
except ImportError:
    HAS_PICKLE = False

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

app = Flask(__name__)
CORS(app)

# Traffic classes
TRAFFIC_CLASSES = [
    'benign_web',
    'benign_streaming', 
    'c2_traffic',
    'data_exfil',
    'tunnel',
    'malware'
]

@dataclass
class InferenceRequest:
    """Represents a single inference request"""
    request_id: str
    features: np.ndarray
    timestamp: float
    callback: callable = None


class MockInferenceEngine:
    """
    Mock inference engine for testing without ML model
    Returns realistic-looking predictions based on simple heuristics
    """
    def __init__(self):
        self.total_requests = 0
        self.total_inference_time = 0
        logger.info("Mock inference engine initialized (NO MODEL REQUIRED)")
    
    def predict(self, features: np.ndarray, request_id: str = None) -> Dict:
        """Generate mock predictions"""
        start_time = time.time()
        
        # Simple heuristics based on features
        if features.shape[0] == 1:
            features = features[0]
        
        # Use simple rules to assign classes
        # Feature indices: 0=packet_count, 1=byte_count, 2=duration, ...
        packet_count = features[0] if len(features) > 0 else 50
        byte_count = features[1] if len(features) > 1 else 10000
        entropy = features[17] if len(features) > 17 else 5.0
        
        # Determine class based on simple rules
        if entropy > 7.0 and byte_count > 50000:
            predicted_class = 'data_exfil'
            confidence = 0.85
        elif packet_count < 20 and byte_count < 5000:
            predicted_class = 'c2_traffic'
            confidence = 0.75
        elif byte_count > 100000:
            predicted_class = 'benign_streaming'
            confidence = 0.90
        else:
            predicted_class = 'benign_web'
            confidence = 0.95
        
        # Create probability distribution
        probs = {}
        for cls in TRAFFIC_CLASSES:
            if cls == predicted_class:
                probs[cls] = confidence
            else:
                probs[cls] = (1.0 - confidence) / (len(TRAFFIC_CLASSES) - 1)
        
        inference_time = time.time() - start_time
        self.total_requests += 1
        self.total_inference_time += inference_time
        
        return {
            'request_id': request_id or str(time.time()),
            'predicted_class': predicted_class,
            'confidence': confidence,
            'probabilities': probs,
            'inference_time_ms': inference_time * 1000,
            'mock_mode': True
        }
    
    def get_metrics(self) -> Dict:
        """Get metrics"""
        avg_time = (self.total_inference_time / self.total_requests * 1000 
                   if self.total_requests > 0 else 0)
        return {
            'total_requests': self.total_requests,
            'avg_inference_time_ms': avg_time,
            'queue_size': 0,
            'mock_mode': True
        }


class PickleInferenceEngine:
    """
    Inference engine for scikit-learn models saved with pickle
    """
    def __init__(self, model_path: str):
        self.model_path = model_path
        self.total_requests = 0
        self.total_inference_time = 0
        
        # Load model
        with open(model_path, 'rb') as f:
            model_data = pickle.load(f)
        
        self.model = model_data['model']
        self.scaler = model_data.get('scaler')
        self.classes = model_data.get('classes', TRAFFIC_CLASSES)
        
        logger.info(f"Pickle model loaded from: {model_path}")
    
    def predict(self, features: np.ndarray, request_id: str = None) -> Dict:
        """Make prediction"""
        start_time = time.time()
        
        # Scale features if scaler available
        if self.scaler:
            features = self.scaler.transform(features)
        
        # Predict
        predictions = self.model.predict(features)
        probabilities = self.model.predict_proba(features)
        
        # Get result for first sample
        pred_idx = predictions[0]
        pred_class = self.classes[pred_idx] if pred_idx < len(self.classes) else 'unknown'
        probs = probabilities[0]
        confidence = float(max(probs))
        
        # Create probability dict
        prob_dict = {
            self.classes[i]: float(probs[i]) 
            for i in range(min(len(self.classes), len(probs)))
        }
        
        inference_time = time.time() - start_time
        self.total_requests += 1
        self.total_inference_time += inference_time
        
        return {
            'request_id': request_id or str(time.time()),
            'predicted_class': pred_class,
            'confidence': confidence,
            'probabilities': prob_dict,
            'inference_time_ms': inference_time * 1000
        }
    
    def get_metrics(self) -> Dict:
        """Get metrics"""
        avg_time = (self.total_inference_time / self.total_requests * 1000 
                   if self.total_requests > 0 else 0)
        return {
            'total_requests': self.total_requests,
            'avg_inference_time_ms': avg_time,
            'queue_size': 0
        }


class BatchedInferenceEngine:
    """
    Batched inference engine with CPU optimization
    """
    def __init__(
        self,
        model_path: str,
        batch_size: int = 32,
        max_latency_ms: int = 50,
        num_threads: int = 4
    ):
        self.model_path = model_path
        self.batch_size = batch_size
        self.max_latency_ms = max_latency_ms
        
        # Initialize ONNX Runtime session with CPU optimization
        self.session = self._initialize_session(num_threads)
        
        # Request queue and batch processing
        self.request_queue = Queue()
        self.current_batch = []
        self.batch_lock = threading.Lock()
        
        # Start batch processing thread
        self.processing_thread = threading.Thread(target=self._batch_processor, daemon=True)
        self.processing_thread.start()
        
        # Metrics
        self.total_requests = 0
        self.total_inference_time = 0
        
        logger.info(f"Inference engine initialized with model: {model_path}")
    
    def _initialize_session(self, num_threads: int) -> ort.InferenceSession:
        """Initialize ONNX Runtime session with CPU optimizations"""
        
        # Check if model exists, if not create a dummy model
        if not os.path.exists(self.model_path):
            logger.warning(f"Model not found at {self.model_path}, creating dummy model")
            self._create_dummy_model()
        
        # Session options for CPU optimization
        sess_options = ort.SessionOptions()
        sess_options.intra_op_num_threads = num_threads
        sess_options.inter_op_num_threads = 1
        sess_options.execution_mode = ort.ExecutionMode.ORT_SEQUENTIAL
        sess_options.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
        
        # CPU provider with optimization
        providers = [
            ('CPUExecutionProvider', {
                'arena_extend_strategy': 'kNextPowerOfTwo',
                'do_copy_in_default_stream': True,
            })
        ]
        
        session = ort.InferenceSession(
            self.model_path,
            sess_options,
            providers=providers
        )
        
        # Validate input/output
        input_info = session.get_inputs()[0]
        output_info = session.get_outputs()[0]
        
        logger.info(f"Model input shape: {input_info.shape}, dtype: {input_info.type}")
        logger.info(f"Model output shape: {output_info.shape}, dtype: {output_info.type}")
        
        return session
    
    def _create_dummy_model(self):
        """Create a dummy ONNX model for testing"""
        import tensorflow as tf
        import tf2onnx
        
        # Simple neural network
        model = tf.keras.Sequential([
            tf.keras.layers.Input(shape=(30,)),
            tf.keras.layers.Dense(64, activation='relu'),
            tf.keras.layers.Dropout(0.3),
            tf.keras.layers.Dense(32, activation='relu'),
            tf.keras.layers.Dropout(0.2),
            tf.keras.layers.Dense(len(TRAFFIC_CLASSES), activation='softmax')
        ])
        
        # Compile model
        model.compile(
            optimizer='adam',
            loss='categorical_crossentropy',
            metrics=['accuracy']
        )
        
        # Create dummy data
        X_dummy = np.random.randn(100, 30).astype(np.float32)
        y_dummy = np.random.randint(0, len(TRAFFIC_CLASSES), 100)
        y_dummy = tf.keras.utils.to_categorical(y_dummy, len(TRAFFIC_CLASSES))
        
        # Train briefly
        model.fit(X_dummy, y_dummy, epochs=1, verbose=0)
        
        # Convert to ONNX
        input_signature = [tf.TensorSpec([None, 30], tf.float32)]
        onnx_model, _ = tf2onnx.convert.from_keras(model, input_signature)
        
        # Save model
        os.makedirs(os.path.dirname(self.model_path), exist_ok=True)
        with open(self.model_path, 'wb') as f:
            f.write(onnx_model.SerializeToString())
        
        logger.info(f"Created dummy model at {self.model_path}")
    
    def _batch_processor(self):
        """Background thread for batch processing"""
        while True:
            try:
                # Wait for first request
                request = self.request_queue.get(timeout=1)
                
                with self.batch_lock:
                    self.current_batch = [request]
                    batch_start_time = time.time()
                    
                    # Collect more requests until batch is full or timeout
                    while (
                        len(self.current_batch) < self.batch_size and
                        (time.time() - batch_start_time) * 1000 < self.max_latency_ms
                    ):
                        try:
                            timeout = (self.max_latency_ms / 1000) - (time.time() - batch_start_time)
                            if timeout > 0:
                                request = self.request_queue.get(timeout=timeout)
                                self.current_batch.append(request)
                        except:
                            break
                    
                    # Process batch
                    if self.current_batch:
                        self._process_batch(self.current_batch)
                        self.current_batch = []
                        
            except:
                continue
    
    def _process_batch(self, batch: List[InferenceRequest]):
        """Process a batch of inference requests"""
        try:
            # Stack features
            features = np.vstack([req.features for req in batch]).astype(np.float32)
            
            # Ensure correct shape (batch_size, 30)
            if features.shape[1] != 30:
                # Pad or truncate to 30 features
                if features.shape[1] < 30:
                    features = np.pad(features, ((0, 0), (0, 30 - features.shape[1])))
                else:
                    features = features[:, :30]
            
            # Run inference
            start_time = time.time()
            outputs = self.session.run(None, {'input': features})
            inference_time = time.time() - start_time
            
            # Get probabilities
            probabilities = outputs[0]
            
            # Process results for each request
            for i, req in enumerate(batch):
                probs = probabilities[i]
                predicted_class_idx = np.argmax(probs)
                confidence = float(probs[predicted_class_idx])
                
                result = {
                    'request_id': req.request_id,
                    'predicted_class': TRAFFIC_CLASSES[predicted_class_idx],
                    'confidence': confidence,
                    'probabilities': {
                        cls: float(probs[j]) 
                        for j, cls in enumerate(TRAFFIC_CLASSES)
                    },
                    'inference_time_ms': (inference_time / len(batch)) * 1000
                }
                
                # Call callback if provided
                if req.callback:
                    req.callback(result)
            
            # Update metrics
            self.total_requests += len(batch)
            self.total_inference_time += inference_time
            
            logger.debug(f"Processed batch of {len(batch)} requests in {inference_time*1000:.2f}ms")
            
        except Exception as e:
            logger.error(f"Error processing batch: {str(e)}")
            # Return error for all requests in batch
            for req in batch:
                if req.callback:
                    req.callback({'error': str(e)})
    
    def predict(self, features: np.ndarray, request_id: str = None) -> Dict:
        """
        Synchronous prediction interface
        """
        result_queue = Queue()
        
        def callback(result):
            result_queue.put(result)
        
        req = InferenceRequest(
            request_id=request_id or str(time.time()),
            features=features,
            timestamp=time.time(),
            callback=callback
        )
        
        self.request_queue.put(req)
        
        # Wait for result
        result = result_queue.get(timeout=1)
        return result
    
    def get_metrics(self) -> Dict:
        """Get inference engine metrics"""
        avg_inference_time = (
            self.total_inference_time / self.total_requests * 1000
            if self.total_requests > 0 else 0
        )
        
        return {
            'total_requests': self.total_requests,
            'avg_inference_time_ms': avg_inference_time,
            'queue_size': self.request_queue.qsize()
        }


# Global inference engine
inference_engine = None


@app.route('/health', methods=['GET'])
def health():
    """Health check endpoint"""
    if inference_engine:
        metrics = inference_engine.get_metrics()
        return jsonify({
            'status': 'healthy',
            'metrics': metrics
        })
    return jsonify({'status': 'initializing'}), 503


@app.route('/predict', methods=['POST'])
def predict():
    """
    Prediction endpoint
    Expects JSON with 'features' array of 30 float values
    """
    try:
        data = request.get_json()
        
        if 'features' not in data:
            return jsonify({'error': 'Missing features in request'}), 400
        
        features = np.array(data['features'], dtype=np.float32)
        
        # Validate feature shape
        if features.ndim == 1:
            features = features.reshape(1, -1)
        
        if features.shape[1] != 30:
            return jsonify({
                'error': f'Expected 30 features, got {features.shape[1]}'
            }), 400
        
        # Get request ID if provided
        request_id = data.get('request_id', str(time.time()))
        
        # Perform prediction
        result = inference_engine.predict(features, request_id)
        
        if 'error' in result:
            return jsonify(result), 500
        
        return jsonify(result)
        
    except Exception as e:
        logger.error(f"Prediction error: {str(e)}")
        return jsonify({'error': str(e)}), 500


@app.route('/predict_batch', methods=['POST'])
def predict_batch():
    """
    Batch prediction endpoint
    Expects JSON with 'batch' array of feature arrays
    """
    try:
        data = request.get_json()
        
        if 'batch' not in data:
            return jsonify({'error': 'Missing batch in request'}), 400
        
        batch_features = data['batch']
        results = []
        
        for i, features in enumerate(batch_features):
            features_array = np.array(features, dtype=np.float32).reshape(1, -1)
            result = inference_engine.predict(features_array, f"batch_{i}")
            results.append(result)
        
        return jsonify({'results': results})
        
    except Exception as e:
        logger.error(f"Batch prediction error: {str(e)}")
        return jsonify({'error': str(e)}), 500


@app.route('/model_info', methods=['GET'])
def model_info():
    """Get model information"""
    return jsonify({
        'classes': TRAFFIC_CLASSES,
        'num_classes': len(TRAFFIC_CLASSES),
        'input_features': 30,
        'model_path': inference_engine.model_path if inference_engine else None
    })


def initialize_engine():
    """Initialize the inference engine"""
    global inference_engine
    
    # Check for mock mode
    mock_mode = os.getenv('MOCK_ML_INFERENCE', 'false').lower() == 'true'
    
    if mock_mode:
        logger.info("=" * 60)
        logger.info("MOCK MODE ENABLED - No ML model required!")
        logger.info("Using rule-based predictions for testing")
        logger.info("=" * 60)
        inference_engine = MockInferenceEngine()
        return
    
    # Try to find a model (pickle or ONNX)
    model_paths = [
        os.getenv('MODEL_PATH', ''),
        './models/traffic_classifier.pkl',
        '../models/traffic_classifier.pkl',
        './models/traffic_classifier.onnx',
        '../models/traffic_classifier.onnx'
    ]
    
    found_model = None
    model_type = None
    
    for path in model_paths:
        if path and os.path.exists(path):
            found_model = path
            if path.endswith('.pkl'):
                model_type = 'pickle'
            elif path.endswith('.onnx'):
                model_type = 'onnx'
            break
    
    # Initialize appropriate engine
    if found_model:
        logger.info(f"Found model: {found_model} (type: {model_type})")
        
        if model_type == 'pickle' and HAS_PICKLE:
            try:
                inference_engine = PickleInferenceEngine(found_model)
                logger.info("Pickle inference engine initialized successfully")
                return
            except Exception as e:
                logger.error(f"Failed to load pickle model: {e}")
        
        elif model_type == 'onnx' and HAS_ONNX:
            try:
                batch_size = int(os.getenv('BATCH_SIZE', 32))
                max_latency_ms = int(os.getenv('MAX_LATENCY_MS', 50))
                num_threads = int(os.getenv('NUM_THREADS', 4))
                
                inference_engine = BatchedInferenceEngine(
                    model_path=found_model,
                    batch_size=batch_size,
                    max_latency_ms=max_latency_ms,
                    num_threads=num_threads
                )
                logger.info("ONNX inference engine initialized successfully")
                return
            except Exception as e:
                logger.error(f"Failed to load ONNX model: {e}")
    
    # Fallback to mock mode
    logger.warning("=" * 60)
    logger.warning("No ML model found! Falling back to MOCK MODE")
    logger.warning("This is OK for testing, but train a model for production")
    logger.warning("")
    logger.warning("To train a model:")
    logger.warning("  cd ml/training")
    logger.warning("  python train_model_simple.py")
    logger.warning("")
    logger.warning("Or explicitly enable mock mode in .env:")
    logger.warning("  MOCK_ML_INFERENCE=true")
    logger.warning("=" * 60)
    inference_engine = MockInferenceEngine()


if __name__ == '__main__':
    # Initialize engine
    initialize_engine()
    
    # Run Flask app
    port = int(os.getenv('ML_PORT', 8001))
    debug = os.getenv('DEBUG', 'False').lower() == 'true'
    
    logger.info(f"Starting ML inference server on port {port}")
    app.run(host='0.0.0.0', port=port, debug=debug, threaded=True)
