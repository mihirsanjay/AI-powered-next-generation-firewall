#!/usr/bin/env python3
"""
AegisForge NGFW - Performance Benchmark Script
Tests system performance and throughput
"""

import requests
import time
import statistics
import json
import argparse
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from collections import defaultdict

# API Configuration
API_BASE = "http://localhost:8080/api/v1"
ML_BASE = "http://localhost:8001"

class Benchmark:
    def __init__(self, verbose=False):
        self.verbose = verbose
        self.results = defaultdict(list)
        
    def log(self, message):
        if self.verbose:
            print(f"[{datetime.now().strftime('%H:%M:%S')}] {message}")
    
    def test_api_latency(self, iterations=100):
        """Test API endpoint latency"""
        print("\n[1/5] Testing API Latency...")
        print("=" * 60)
        
        endpoints = {
            "health": f"{API_BASE}/health",
            "metrics": f"{API_BASE}/metrics/realtime",
            "alerts": f"{API_BASE}/alerts?limit=10",
            "policies": f"{API_BASE}/policies",
            "flows": f"{API_BASE}/flows/stats"
        }
        
        results = {}
        
        for name, url in endpoints.items():
            latencies = []
            failures = 0
            
            self.log(f"Testing {name} endpoint...")
            
            for i in range(iterations):
                try:
                    start = time.time()
                    response = requests.get(url, timeout=5)
                    latency = (time.time() - start) * 1000  # Convert to ms
                    
                    if response.status_code == 200:
                        latencies.append(latency)
                    else:
                        failures += 1
                except Exception as e:
                    failures += 1
                    self.log(f"Error on iteration {i}: {e}")
            
            if latencies:
                results[name] = {
                    "min": min(latencies),
                    "max": max(latencies),
                    "avg": statistics.mean(latencies),
                    "median": statistics.median(latencies),
                    "p95": sorted(latencies)[int(len(latencies) * 0.95)],
                    "p99": sorted(latencies)[int(len(latencies) * 0.99)],
                    "failures": failures,
                    "success_rate": ((iterations - failures) / iterations) * 100
                }
        
        # Print results
        print(f"\n{'Endpoint':<15} {'Avg (ms)':<10} {'P95 (ms)':<10} {'P99 (ms)':<10} {'Success %':<10}")
        print("-" * 60)
        for name, stats in results.items():
            print(f"{name:<15} {stats['avg']:<10.2f} {stats['p95']:<10.2f} {stats['p99']:<10.2f} {stats['success_rate']:<10.1f}")
        
        return results
    
    def test_concurrent_requests(self, num_threads=10, requests_per_thread=50):
        """Test concurrent request handling"""
        print(f"\n[2/5] Testing Concurrent Requests ({num_threads} threads, {requests_per_thread} req/thread)...")
        print("=" * 60)
        
        url = f"{API_BASE}/metrics/realtime"
        total_requests = num_threads * requests_per_thread
        
        def make_request(thread_id):
            latencies = []
            failures = 0
            
            for i in range(requests_per_thread):
                try:
                    start = time.time()
                    response = requests.get(url, timeout=5)
                    latency = (time.time() - start) * 1000
                    
                    if response.status_code == 200:
                        latencies.append(latency)
                    else:
                        failures += 1
                except Exception as e:
                    failures += 1
            
            return latencies, failures
        
        start_time = time.time()
        all_latencies = []
        total_failures = 0
        
        with ThreadPoolExecutor(max_workers=num_threads) as executor:
            futures = [executor.submit(make_request, i) for i in range(num_threads)]
            
            for future in as_completed(futures):
                latencies, failures = future.result()
                all_latencies.extend(latencies)
                total_failures += failures
        
        duration = time.time() - start_time
        throughput = total_requests / duration
        
        print(f"\nTotal Requests:   {total_requests}")
        print(f"Successful:       {len(all_latencies)}")
        print(f"Failed:           {total_failures}")
        print(f"Duration:         {duration:.2f}s")
        print(f"Throughput:       {throughput:.2f} req/s")
        
        if all_latencies:
            print(f"\nLatency Stats:")
            print(f"  Min:      {min(all_latencies):.2f} ms")
            print(f"  Max:      {max(all_latencies):.2f} ms")
            print(f"  Average:  {statistics.mean(all_latencies):.2f} ms")
            print(f"  Median:   {statistics.median(all_latencies):.2f} ms")
        
        return {
            "throughput": throughput,
            "success_rate": (len(all_latencies) / total_requests) * 100,
            "avg_latency": statistics.mean(all_latencies) if all_latencies else 0
        }
    
    def test_ml_inference_performance(self, iterations=50):
        """Test ML inference service performance"""
        print(f"\n[3/5] Testing ML Inference Performance...")
        print("=" * 60)
        
        url = f"{ML_BASE}/predict"
        
        # Sample feature vector
        sample_features = {
            "features": [
                [100, 50000, 1000, 500, 150, 10, 5000, 50, 25, 1.2, 256, 1, 1, 1, 1, 0, 0.9, 5.5, 443]
                for _ in range(32)  # Batch of 32
            ]
        }
        
        latencies = []
        failures = 0
        
        self.log(f"Sending {iterations} batched inference requests...")
        
        for i in range(iterations):
            try:
                start = time.time()
                response = requests.post(url, json=sample_features, timeout=10)
                latency = (time.time() - start) * 1000
                
                if response.status_code == 200:
                    latencies.append(latency)
                else:
                    failures += 1
                    self.log(f"ML inference failed: {response.status_code}")
            except Exception as e:
                failures += 1
                self.log(f"ML inference error: {e}")
        
        if latencies:
            batch_size = 32
            throughput = (len(latencies) * batch_size) / (sum(latencies) / 1000)
            
            print(f"\nInference Stats (batch size: {batch_size}):")
            print(f"  Total batches:     {len(latencies)}")
            print(f"  Failed batches:    {failures}")
            print(f"  Avg latency:       {statistics.mean(latencies):.2f} ms")
            print(f"  P95 latency:       {sorted(latencies)[int(len(latencies) * 0.95)]:.2f} ms")
            print(f"  Throughput:        {throughput:.2f} inferences/s")
            print(f"  Latency per item:  {statistics.mean(latencies) / batch_size:.2f} ms")
        else:
            print("\n⚠ ML inference service not responding")
            print("Make sure the ML service is running: cd ml/inference && python server.py")
        
        return {
            "avg_latency": statistics.mean(latencies) if latencies else 0,
            "throughput": throughput if latencies else 0,
            "success_rate": (len(latencies) / iterations) * 100 if iterations > 0 else 0
        }
    
    def test_websocket_performance(self):
        """Test WebSocket connection and data streaming"""
        print(f"\n[4/5] Testing WebSocket Performance...")
        print("=" * 60)
        
        try:
            import websocket
            
            ws_url = "ws://localhost:8080/ws"
            messages_received = 0
            start_time = time.time()
            test_duration = 10  # seconds
            
            def on_message(ws, message):
                nonlocal messages_received
                messages_received += 1
            
            def on_error(ws, error):
                self.log(f"WebSocket error: {error}")
            
            def on_close(ws, close_status_code, close_msg):
                self.log("WebSocket closed")
            
            self.log("Connecting to WebSocket...")
            ws = websocket.WebSocketApp(
                ws_url,
                on_message=on_message,
                on_error=on_error,
                on_close=on_close
            )
            
            import threading
            ws_thread = threading.Thread(target=ws.run_forever)
            ws_thread.daemon = True
            ws_thread.start()
            
            time.sleep(test_duration)
            ws.close()
            
            duration = time.time() - start_time
            message_rate = messages_received / duration
            
            print(f"\nWebSocket Stats ({test_duration}s test):")
            print(f"  Messages received:  {messages_received}")
            print(f"  Message rate:       {message_rate:.2f} msg/s")
            print(f"  Status:             {'✓ OK' if messages_received > 0 else '✗ No data'}")
            
            return {
                "message_rate": message_rate,
                "total_messages": messages_received
            }
            
        except ImportError:
            print("\n⚠ websocket-client not installed")
            print("Install with: pip install websocket-client")
            return None
        except Exception as e:
            print(f"\n✗ WebSocket test failed: {e}")
            return None
    
    def test_system_capacity(self):
        """Test overall system capacity"""
        print(f"\n[5/5] Testing System Capacity...")
        print("=" * 60)
        
        try:
            # Get flow stats
            flow_response = requests.get(f"{API_BASE}/flows/stats", timeout=5)
            flow_stats = flow_response.json() if flow_response.status_code == 200 else {}
            
            # Get alert stats
            alert_response = requests.get(f"{API_BASE}/alerts/stats", timeout=5)
            alert_stats = alert_response.json() if alert_response.status_code == 200 else {}
            
            # Get metrics
            metrics_response = requests.get(f"{API_BASE}/metrics/realtime", timeout=5)
            metrics = metrics_response.json() if metrics_response.status_code == 200 else {}
            
            print(f"\nSystem Metrics:")
            print(f"  Flows processed:     {flow_stats.get('total_flows', 'N/A')}")
            print(f"  Flows/second:        {flow_stats.get('flows_per_second', 'N/A')}")
            print(f"  Total alerts:        {alert_stats.get('total', 'N/A')}")
            print(f"  Critical alerts:     {alert_stats.get('by_severity', {}).get('critical', 'N/A')}")
            print(f"  Policy evaluations:  {metrics.get('policy_decisions', 'N/A')}")
            
            return {
                "flows_per_second": flow_stats.get('flows_per_second', 0),
                "total_alerts": alert_stats.get('total', 0)
            }
            
        except Exception as e:
            print(f"\n✗ System capacity test failed: {e}")
            return None
    
    def run_all_tests(self):
        """Run complete benchmark suite"""
        print("\n" + "=" * 60)
        print("  AegisForge NGFW Performance Benchmark")
        print("=" * 60)
        print(f"Started at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        
        overall_start = time.time()
        
        results = {
            "api_latency": self.test_api_latency(iterations=100),
            "concurrent_requests": self.test_concurrent_requests(num_threads=10, requests_per_thread=50),
            "ml_inference": self.test_ml_inference_performance(iterations=50),
            "websocket": self.test_websocket_performance(),
            "system_capacity": self.test_system_capacity()
        }
        
        overall_duration = time.time() - overall_start
        
        # Summary
        print("\n" + "=" * 60)
        print("  Benchmark Summary")
        print("=" * 60)
        print(f"\nTotal duration: {overall_duration:.2f}s")
        print(f"\nKey Metrics:")
        print(f"  API Avg Latency:     {results['concurrent_requests']['avg_latency']:.2f} ms")
        print(f"  API Throughput:      {results['concurrent_requests']['throughput']:.2f} req/s")
        print(f"  ML Throughput:       {results['ml_inference']['throughput']:.2f} inferences/s")
        print(f"  System Flow Rate:    {results['system_capacity']['flows_per_second'] if results['system_capacity'] else 'N/A'} flows/s")
        
        # Save results
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        output_file = f"benchmark_results_{timestamp}.json"
        with open(output_file, 'w') as f:
            json.dump(results, f, indent=2)
        
        print(f"\nResults saved to: {output_file}")
        print("\n" + "=" * 60)
        
        return results


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="AegisForge NGFW Performance Benchmark")
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose output")
    parser.add_argument("--quick", action="store_true", help="Run quick benchmark (fewer iterations)")
    
    args = parser.parse_args()
    
    benchmark = Benchmark(verbose=args.verbose)
    
    try:
        benchmark.run_all_tests()
    except KeyboardInterrupt:
        print("\n\nBenchmark interrupted by user")
    except Exception as e:
        print(f"\n\nBenchmark failed: {e}")
        import traceback
        traceback.print_exc()
