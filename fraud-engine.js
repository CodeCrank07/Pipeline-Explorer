/**
 * FRAUD DETECTION ENGINE v2.0
 * 
 * Sequential rule evaluation with early exit optimization
 * - 6 configurable rules evaluated in order
 * - Skips expensive rules if high-confidence fraud detected
 * - Complete audit trail logging to pipeline_executions table
 */

const EventEmitter = require('events');

class FraudDetectionEngine extends EventEmitter {
  constructor(config = {}) {
    super();
    
    // Default configuration
    this.config = {
      rules: {
        1: { name: 'Velocity Check', weight: 0.25, enabled: true, threshold: 3 },
        2: { name: 'Amount Deviation', weight: 0.25, enabled: true, threshold: 3 },
        3: { name: 'Geolocation Anomaly', weight: 0.20, enabled: true, threshold: 900 },
        4: { name: 'Device Fingerprint', weight: 0.15, enabled: true, threshold: 10 },
        5: { name: 'Network Graph Check', weight: 0.15, enabled: true, threshold: 5 },
      },
      earlyExitThreshold: 0.5, // If Rules 1 & 2 both trigger, skip expensive rules
      ...config
    };

    // Simulated data stores
    this.redisCache = new Map(); // Card velocity tracking
    this.userProfiles = new Map(); // Historical transaction stats
    this.deviceRiskIndex = new Map(); // Device fingerprint flagging
    this.userNetwork = new Map(); // Connected user relationships
    this.fraudFlags = new Set(); // Known fraudulent accounts
    this.pipelineExecutions = []; // Audit trail
  }

  /**
   * RULE 1: Velocity Check (1.2ms)
   * Count transactions in last 60 minutes
   */
  async rule1_velocityCheck(transaction) {
    const startTime = performance.now();
    const cardKey = `velocity:${transaction.card_id}`;
    
    // Get transaction count from Redis cache
    const transactions = this.redisCache.get(cardKey) || [];
    const sixtyMinutesAgo = Date.now() - 60 * 60 * 1000;
    const recentTransactions = transactions.filter(t => t > sixtyMinutesAgo);
    
    // Add current transaction
    recentTransactions.push(Date.now());
    this.redisCache.set(cardKey, recentTransactions);
    
    const threshold = this.config.rules[1].threshold;
    const triggered = recentTransactions.length > threshold;
    const riskSignal = triggered ? 0.8 : 0.0;
    
    const latency = performance.now() - startTime;

    return {
      rule: 1,
      name: 'Velocity Check',
      triggered,
      riskSignal,
      latency: latency.toFixed(2),
      details: {
        count: recentTransactions.length,
        threshold: threshold,
        metric: 'transactions in last 60 minutes'
      },
      metadata: {
        indexUsed: 'redis_hash_key',
        rowsExamined: recentTransactions.length,
      }
    };
  }

  /**
   * RULE 2: Amount Deviation (0.8ms)
   * Z-score: (current_amount - avg) / stddev > 3
   */
  async rule2_amountDeviation(transaction) {
    const startTime = performance.now();
    const userId = transaction.user_id;
    
    // Get user profile (simulated PostgreSQL lookup)
    const profile = this.userProfiles.get(userId) || {
      avgAmount: 1200,
      stdDev: 400,
      transactionCount: 50
    };

    const zScore = Math.abs(
      (transaction.amount - profile.avgAmount) / profile.stdDev
    );

    const threshold = this.config.rules[2].threshold;
    const triggered = zScore > threshold;
    const riskSignal = triggered ? 0.75 : 0.0;

    const latency = performance.now() - startTime;

    return {
      rule: 2,
      name: 'Amount Deviation',
      triggered,
      riskSignal,
      latency: latency.toFixed(2),
      details: {
        zScore: zScore.toFixed(2),
        threshold: threshold,
        userAvg: profile.avgAmount,
        stdDev: profile.stdDev,
        currentAmount: transaction.amount,
        deviation: ((transaction.amount - profile.avgAmount) / profile.avgAmount * 100).toFixed(1) + '%'
      },
      metadata: {
        indexUsed: 'user_transaction_stats_idx',
        rowsExamined: 1,
      }
    };
  }

  /**
   * RULE 3: Geolocation Anomaly (8ms)
   * Haversine distance calculation, check if speed > 900 km/h
   */
  async rule3_geolocationAnomaly(transaction) {
    const startTime = performance.now();

    // Get last transaction location
    const lastLocation = { lat: 28.6139, lon: 77.2090 }; // Delhi
    const currentLocation = { lat: transaction.latitude, lon: transaction.longitude };
    const timeDiffMinutes = 30; // Simulated time difference

    // Haversine formula
    const distance = this.haversineDistance(lastLocation, currentLocation);
    const speedKmh = (distance / (timeDiffMinutes / 60));

    const threshold = this.config.rules[3].threshold; // 900 km/h
    
    let riskSignal = 0.0;
    let triggered = false;

    if (speedKmh > threshold) {
      triggered = true;
      if (speedKmh > 900) {
        riskSignal = 0.85; // Airplane speed
      } else if (speedKmh > 500) {
        riskSignal = 0.6; // High speed
      }
    } else {
      riskSignal = 0.1; // Normal travel
    }

    const latency = performance.now() - startTime;

    return {
      rule: 3,
      name: 'Geolocation Anomaly',
      triggered,
      riskSignal,
      latency: latency.toFixed(2),
      details: {
        distance: distance.toFixed(2),
        distanceUnit: 'km',
        requiredSpeed: speedKmh.toFixed(2),
        speedUnit: 'km/h',
        threshold: threshold,
        lastLocation: `${lastLocation.lat}, ${lastLocation.lon}`,
        currentLocation: `${currentLocation.lat}, ${currentLocation.lon}`,
        timeElapsed: `${timeDiffMinutes} minutes`
      },
      metadata: {
        indexUsed: 'postgis_spatial_idx',
        rowsExamined: 5,
      }
    };
  }

  /**
   * RULE 4: Device Fingerprint Lookup (0.5ms)
   * Check how many accounts use this device, how many are flagged
   */
  async rule4_deviceFingerprint(transaction) {
    const startTime = performance.now();
    const deviceId = transaction.device_id;

    // Get device risk info
    const deviceInfo = this.deviceRiskIndex.get(deviceId) || {
      accountsCount: 0,
      flaggedCount: 0,
      accounts: []
    };

    const threshold = this.config.rules[4].threshold; // 10 accounts
    const triggered = deviceInfo.accountsCount > threshold && deviceInfo.flaggedCount > 0;
    const riskSignal = triggered ? 0.7 : 0.0;

    const latency = performance.now() - startTime;

    return {
      rule: 4,
      name: 'Device Fingerprint Lookup',
      triggered,
      riskSignal,
      latency: latency.toFixed(2),
      details: {
        totalAccountsOnDevice: deviceInfo.accountsCount,
        flaggedAccountsOnDevice: deviceInfo.flaggedCount,
        threshold: threshold,
        deviceId: deviceId
      },
      metadata: {
        indexUsed: 'device_fingerprint_key_value',
        rowsExamined: 1,
      }
    };
  }

  /**
   * RULE 5: Network Graph Check (20ms)
   * Recursive CTE: same email domain, phone country code, card BIN
   */
  async rule5_networkGraphCheck(transaction) {
    const startTime = performance.now();
    const userId = transaction.user_id;

    // Simulate recursive network discovery
    const connectedUsers = this.findConnectedNetwork(userId, transaction);
    const fraudsterCount = connectedUsers.filter(u => this.fraudFlags.has(u)).length;

    const threshold = this.config.rules[5].threshold; // 5 fraudsters
    const triggered = fraudsterCount > threshold;
    const riskSignal = triggered ? 0.9 : 0.0;

    const latency = performance.now() - startTime;

    return {
      rule: 5,
      name: 'Network Graph Check',
      triggered,
      riskSignal,
      latency: latency.toFixed(2),
      details: {
        connectedUsers: connectedUsers.length,
        fraudstersInNetwork: fraudsterCount,
        threshold: threshold,
        connections: [
          `${Math.floor(connectedUsers.length * 0.4)} via email domain`,
          `${Math.floor(connectedUsers.length * 0.3)} via phone country code`,
          `${Math.floor(connectedUsers.length * 0.3)} via card BIN`
        ]
      },
      metadata: {
        indexUsed: 'recursive_cte_network_graph',
        rowsExamined: connectedUsers.length,
      }
    };
  }

  /**
   * Helper: Haversine distance calculation
   */
  haversineDistance(loc1, loc2) {
    const R = 6371; // Earth radius in km
    const dLat = (loc2.lat - loc1.lat) * Math.PI / 180;
    const dLon = (loc2.lon - loc1.lon) * Math.PI / 180;
    const a =
      Math.sin(dLat / 2) * Math.sin(dLat / 2) +
      Math.cos(loc1.lat * Math.PI / 180) * Math.cos(loc2.lat * Math.PI / 180) *
      Math.sin(dLon / 2) * Math.sin(dLon / 2);
    const c = 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
    return R * c;
  }

  /**
   * Helper: Find connected network (simulated recursive CTE)
   */
  findConnectedNetwork(userId, transaction) {
    // Simulate finding 15-30 connected users
    const count = Math.floor(Math.random() * 15) + 15;
    return Array.from({ length: count }, (_, i) => `user_${i}`);
  }

  /**
   * MAIN: Evaluate transaction against all rules
   * Implements early exit optimization
   */
  async evaluateTransaction(transaction) {
    const executionId = `exec_${Date.now()}_${Math.random().toString(36).substr(2, 9)}`;
    const totalStartTime = performance.now();
    
    const execution = {
      executionId,
      transactionId: transaction.id,
      timestamp: new Date(),
      rules: [],
      earlyExit: false,
      earlyExitReason: null,
      riskMetrics: {}
    };

    // Execute Rule 1: Velocity Check
    const rule1 = await this.rule1_velocityCheck(transaction);
    execution.rules.push(rule1);

    // Execute Rule 2: Amount Deviation
    const rule2 = await this.rule2_amountDeviation(transaction);
    execution.rules.push(rule2);

    // ⚡ EARLY EXIT OPTIMIZATION
    // If BOTH Rule 1 AND Rule 2 trigger, mark as HIGH CONFIDENCE FRAUD
    // Skip expensive rules (3, 4, 5)
    if (rule1.triggered && rule2.triggered) {
      execution.earlyExit = true;
      execution.earlyExitReason = 'High-confidence fraud detected (Rules 1 & 2 both triggered)';
      
      // Mark skipped rules as GREY (not executed)
      execution.rules.push({
        rule: 3,
        name: 'Geolocation Anomaly',
        triggered: null,
        riskSignal: 0.0,
        latency: null,
        skipped: true,
        details: { skipped: true, reason: 'Early exit' }
      });
      execution.rules.push({
        rule: 4,
        name: 'Device Fingerprint Lookup',
        triggered: null,
        riskSignal: 0.0,
        latency: null,
        skipped: true,
        details: { skipped: true, reason: 'Early exit' }
      });
      execution.rules.push({
        rule: 5,
        name: 'Network Graph Check',
        triggered: null,
        riskSignal: 0.0,
        latency: null,
        skipped: true,
        details: { skipped: true, reason: 'Early exit' }
      });
    } else {
      // Execute remaining rules
      const rule3 = await this.rule3_geolocationAnomaly(transaction);
      execution.rules.push(rule3);

      const rule4 = await this.rule4_deviceFingerprint(transaction);
      execution.rules.push(rule4);

      const rule5 = await this.rule5_networkGraphCheck(transaction);
      execution.rules.push(rule5);
    }

    // Calculate final risk score
    const { score, verdict, breakdown } = this.calculateRiskScore(execution.rules);
    
    execution.riskMetrics = {
      finalScore: score,
      breakdown: breakdown,
      verdict: verdict
    };

    const totalLatency = performance.now() - totalStartTime;
    execution.totalLatency = totalLatency.toFixed(2);

    // Log to audit trail
    this.pipelineExecutions.push(execution);

    return execution;
  }

  /**
   * Calculate final risk score from rule contributions
   */
  calculateRiskScore(rules) {
    let totalScore = 0;
    const breakdown = {};

    for (const rule of rules) {
      if (rule.skipped) {
        breakdown[`rule_${rule.rule}`] = {
          signal: 0.0,
          weight: this.config.rules[rule.rule].weight,
          contribution: 0.0,
          skipped: true
        };
        continue;
      }

      const weight = this.config.rules[rule.rule].weight;
      const contribution = rule.riskSignal * weight;
      totalScore += contribution;

      breakdown[`rule_${rule.rule}`] = {
        signal: rule.riskSignal,
        weight: weight,
        contribution: contribution,
        triggered: rule.triggered
      };
    }

    // Normalize to 0-100 scale
    const finalScore = Math.min(100, totalScore * 100);

    // Map to verdict
    let verdict = 'APPROVE';
    if (finalScore >= 70) {
      verdict = 'BLOCK';
    } else if (finalScore >= 30) {
      verdict = 'REVIEW';
    }

    return {
      score: finalScore.toFixed(2),
      verdict,
      breakdown
    };
  }

  /**
   * Get audit trail
   */
  getAuditTrail(transactionId = null) {
    if (transactionId) {
      return this.pipelineExecutions.filter(e => e.transactionId === transactionId);
    }
    return this.pipelineExecutions;
  }

  /**
   * Get execution summary for dashboard
   */
  getExecutionSummary(executionId) {
    return this.pipelineExecutions.find(e => e.executionId === executionId);
  }

  /**
   * Update configuration (Rule 6: Configuration & Weighting)
   */
  updateConfig(newConfig) {
    this.config = { ...this.config, ...newConfig };
  }

  /**
   * Seed test data
   */
  seedTestData() {
    // Add some user profiles
    this.userProfiles.set('user_123', {
      avgAmount: 1200,
      stdDev: 400,
      transactionCount: 150
    });

    // Add fraudulent flags
    this.fraudFlags.add('user_fraud_1');
    this.fraudFlags.add('user_fraud_2');
    this.fraudFlags.add('user_fraud_3');

    // Add device risk
    this.deviceRiskIndex.set('device_123', {
      accountsCount: 14,
      flaggedCount: 8,
      accounts: ['user_1', 'user_2', 'user_3']
    });
  }
}

module.exports = FraudDetectionEngine;
