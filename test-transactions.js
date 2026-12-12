/**
 * TEST TRANSACTIONS & USAGE EXAMPLES
 * 
 * Demonstrates all fraud scenarios and the engine's behavior
 */

const FraudDetectionEngine = require('./fraud-engine');

// Initialize engine
const engine = new FraudDetectionEngine();
engine.seedTestData();

// ============================================
// TRANSACTION EXAMPLES
// ============================================

const TRANSACTIONS = {
  
  // 1. LEGITIMATE TRANSACTION
  legitimate: {
    id: 'txn_001_legitimate',
    user_id: 'user_123',
    card_id: 'card_456',
    device_id: 'device_789',
    amount: 1500,
    latitude: 28.6139,
    longitude: 77.2090,
    timestamp: Date.now(),
    description: 'Normal coffee shop purchase'
  },

  // 2. HIGH VELOCITY ATTACK (Rule 1 trigger)
  // 5 transactions in 10 minutes
  velocityAttack: {
    id: 'txn_002_velocity',
    user_id: 'user_124',
    card_id: 'card_velocity',
    device_id: 'device_888',
    amount: 100,
    latitude: 28.6139,
    longitude: 77.2090,
    timestamp: Date.now(),
    description: 'Multiple rapid transactions - velocity attack'
  },

  // 3. UNUSUAL AMOUNT (Rule 2 trigger)
  // User avg: ₹1,200 (σ=₹400), current: ₹47,000
  // Z-score = (47000 - 1200) / 400 = 114.5 (exceeds threshold of 3)
  unusualAmount: {
    id: 'txn_003_amount',
    user_id: 'user_123',
    card_id: 'card_amount',
    device_id: 'device_777',
    amount: 47000,
    latitude: 28.6139,
    longitude: 77.2090,
    timestamp: Date.now(),
    description: 'Unusual amount - 39x user average'
  },

  // 4. IMPOSSIBLE TRAVEL (Rule 3 trigger)
  // Delhi (28.6139, 77.2090) → London (51.5074, -0.1278) = 6,000km in 30 min
  // Required speed: 12,000 km/h (airplane speed)
  impossibleTravel: {
    id: 'txn_004_travel',
    user_id: 'user_125',
    card_id: 'card_travel',
    device_id: 'device_666',
    amount: 500,
    latitude: 51.5074,
    longitude: -0.1278,
    timestamp: Date.now(),
    description: 'Transaction in London 30 min after Delhi transaction'
  },

  // 5. SHARED DEVICE RISK (Rule 4 trigger)
  // Device used by 14 accounts, 8 already flagged
  sharedDeviceFraud: {
    id: 'txn_005_device',
    user_id: 'user_126',
    card_id: 'card_device',
    device_id: 'device_123',
    amount: 300,
    latitude: 28.6139,
    longitude: 77.2090,
    timestamp: Date.now(),
    description: 'Transaction from high-risk shared device'
  },

  // 6. NETWORK FRAUD (Rule 5 trigger)
  // User connected to 8+ fraudsters via email/phone/card
  networkFraud: {
    id: 'txn_006_network',
    user_id: 'user_127',
    card_id: 'card_network',
    device_id: 'device_555',
    amount: 200,
    latitude: 28.6139,
    longitude: 77.2090,
    timestamp: Date.now(),
    description: 'User in network with multiple fraudsters'
  },

  // 7. HIGH CONFIDENCE FRAUD (Rules 1 AND 2 both trigger)
  // ⚡ This triggers early exit optimization, skips rules 3, 4, 5
  // Velocity: 5 transactions in 15 minutes
  // Amount: ₹50,000 (Z-score > 3)
  highConfidenceFraud: {
    id: 'txn_007_high_confidence',
    user_id: 'user_128',
    card_id: 'card_hc',
    device_id: 'device_444',
    amount: 50000,
    latitude: 28.6139,
    longitude: 77.2090,
    timestamp: Date.now(),
    description: 'Multiple rapid transactions with unusual amounts - HIGH CONFIDENCE FRAUD'
  }
};

// ============================================
// TEST RUNNER
// ============================================

async function runTests() {
  console.log('🔍 FRAUD DETECTION ENGINE - TEST SUITE\n');
  console.log('═'.repeat(70));

  const testCases = [
    { name: '✅ Legitimate Transaction', txn: TRANSACTIONS.legitimate },
    { name: '⚠️  Velocity Attack (Rule 1)', txn: TRANSACTIONS.velocityAttack },
    { name: '⚠️  Unusual Amount (Rule 2)', txn: TRANSACTIONS.unusualAmount },
    { name: '⚠️  Impossible Travel (Rule 3)', txn: TRANSACTIONS.impossibleTravel },
    { name: '⚠️  Shared Device Risk (Rule 4)', txn: TRANSACTIONS.sharedDeviceFraud },
    { name: '⚠️  Network Fraud (Rule 5)', txn: TRANSACTIONS.networkFraud },
    { name: '🚨 HIGH CONFIDENCE FRAUD (Rules 1+2 → Early Exit)', txn: TRANSACTIONS.highConfidenceFraud },
  ];

  // Simulate velocity attack by adding transactions to cache
  const velocityCard = 'card_velocity';
  for (let i = 0; i < 5; i++) {
    const key = `velocity:${velocityCard}`;
    const existing = engine.redisCache.get(key) || [];
    existing.push(Date.now() - Math.random() * 5 * 60 * 1000);
    engine.redisCache.set(key, existing);
  }

  // Simulate velocity attack for high confidence case
  const hcCard = 'card_hc';
  for (let i = 0; i < 5; i++) {
    const key = `velocity:${hcCard}`;
    const existing = engine.redisCache.get(key) || [];
    existing.push(Date.now() - Math.random() * 10 * 60 * 1000);
    engine.redisCache.set(key, existing);
  }

  // Add special user profile for unusual amount test
  engine.userProfiles.set('user_123', {
    avgAmount: 1200,
    stdDev: 400,
    transactionCount: 150
  });

  // Add fraudsters to network for network fraud test
  engine.fraudFlags.add('user_connected_1');
  engine.fraudFlags.add('user_connected_2');
  engine.fraudFlags.add('user_connected_3');
  engine.fraudFlags.add('user_connected_4');
  engine.fraudFlags.add('user_connected_5');
  engine.fraudFlags.add('user_connected_6');
  engine.fraudFlags.add('user_connected_7');
  engine.fraudFlags.add('user_connected_8');

  for (const testCase of testCases) {
    console.log(`\n${testCase.name}`);
    console.log('─'.repeat(70));
    
    const result = await engine.evaluateTransaction(testCase.txn);
    displayResult(result);
  }

  console.log('\n' + '═'.repeat(70));
  console.log('\n📊 AUDIT TRAIL SUMMARY');
  console.log('─'.repeat(70));
  
  const auditTrail = engine.getAuditTrail();
  auditTrail.forEach((exec, idx) => {
    console.log(
      `${idx + 1}. ${exec.transactionId} | ` +
      `Score: ${exec.riskMetrics.finalScore}/100 | ` +
      `Verdict: ${exec.riskMetrics.verdict} | ` +
      `Latency: ${exec.totalLatency}ms ` +
      `${exec.earlyExit ? '⚡ (Early Exit)' : ''}`
    );
  });
}

function displayResult(result) {
  console.log(`Transaction ID: ${result.transactionId}`);
  console.log(`Execution ID: ${result.executionId}`);
  console.log(`Timestamp: ${result.timestamp.toISOString()}`);
  console.log(`\nRule Evaluations:`);
  console.log('');

  result.rules.forEach((rule) => {
    const status = rule.skipped
      ? '⏭️  SKIPPED'
      : rule.triggered
        ? '🔴 TRIGGERED'
        : '🟢 CLEAR';

    const latencyStr = rule.latency ? `${rule.latency}ms` : 'N/A';

    console.log(`  ${status} Rule ${rule.rule}: ${rule.name} (${latencyStr})`);
    
    if (!rule.skipped) {
      console.log(`      Risk Signal: ${rule.riskSignal} | Details: ${JSON.stringify(rule.details)}`);
    } else {
      console.log(`      Reason: ${rule.details.reason}`);
    }
  });

  console.log(`\n${result.earlyExit ? '⚡ EARLY EXIT: ' + result.earlyExitReason : ''}`);

  console.log(`\nRisk Score Breakdown:`);
  Object.entries(result.riskMetrics.breakdown).forEach(([key, value]) => {
    const contribution = (value.contribution * 100).toFixed(2);
    const trigger = value.triggered ? '✓' : value.skipped ? '⊘' : '✗';
    console.log(
      `  ${trigger} ${key}: ` +
      `signal=${value.signal} × weight=${value.weight} = ${contribution}%`
    );
  });

  console.log(`\n📈 FINAL DECISION:`);
  console.log(`   Score: ${result.riskMetrics.finalScore}/100`);
  console.log(`   Verdict: ${result.riskMetrics.verdict}`);
  
  if (result.riskMetrics.verdict === 'APPROVE') {
    console.log(`   Action: ✅ AUTO-APPROVE (charge card immediately)`);
  } else if (result.riskMetrics.verdict === 'REVIEW') {
    console.log(`   Action: 🟡 FLAG FOR REVIEW (hold payment, notify analyst)`);
  } else {
    console.log(`   Action: 🚫 BLOCK (decline transaction, log fraud alert)`);
  }

  console.log(`\nExecution Latency: ${result.totalLatency}ms`);
}

// Run tests
runTests().catch(console.error);
