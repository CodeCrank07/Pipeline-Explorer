/**
 * KAFKA CONSUMER FOR FRAUD DETECTION ENGINE
 * 
 * Dequeues transactions from Kafka and evaluates them sequentially
 * Produces fraud verdicts to output topic
 */

const { Kafka } = require('kafkajs');
const FraudDetectionEngine = require('./fraud-engine');
const pg = require('pg');

class FraudDetectionConsumer {
  constructor(config = {}) {
    this.kafka = new Kafka({
      clientId: config.clientId || 'fraud-detection-engine',
      brokers: config.brokers || ['localhost:9093'],
      connectionTimeout: 10000,
      requestTimeout: 30000
    });

    this.inputTopic = config.inputTopic || 'transactions';
    this.verdictTopic = config.verdictTopic || 'fraud-verdicts';
    this.auditTopic = config.auditTopic || 'fraud-audit';
    this.groupId = config.groupId || 'fraud-detection-group';

    this.consumer = null;
    this.producer = null;
    this.engine = new FraudDetectionEngine(config.engineConfig);

    // Database connection pool
    this.pool = new pg.Pool({
      host: config.dbHost || 'localhost',
      port: config.dbPort || 5432,
      database: config.dbName || 'fraud_db',
      user: config.dbUser || 'postgres',
      password: config.dbPassword || 'fraud_password',
      max: 20,
      idleTimeoutMillis: 30000,
      connectionTimeoutMillis: 2000
    });

    this.metrics = {
      processed: 0,
      blocked: 0,
      reviewed: 0,
      approved: 0,
      errors: 0,
      totalLatency: 0
    };
  }

  async connect() {
    try {
      this.consumer = this.kafka.consumer({
        groupId: this.groupId,
        sessionTimeout: 30000,
        heartbeatInterval: 3000,
        rebalanceTimeout: 60000
      });

      this.producer = this.kafka.producer({
        idempotent: true,
        maxInFlightRequests: 5,
        compression: 1 // GZIP
      });

      await this.consumer.connect();
      await this.producer.connect();

      console.log('✅ Kafka connections established');
      return true;
    } catch (error) {
      console.error('❌ Failed to connect to Kafka:', error.message);
      return false;
    }
  }

  async subscribe() {
    try {
      await this.consumer.subscribe({ topic: this.inputTopic, fromBeginning: false });
      console.log(`✅ Subscribed to topic: ${this.inputTopic}`);
    } catch (error) {
      console.error('❌ Failed to subscribe:', error.message);
    }
  }

  async start() {
    try {
      await this.connect();
      await this.subscribe();

      console.log('\n🚀 Starting fraud detection consumer...\n');

      await this.consumer.run({
        eachMessage: async ({ topic, partition, message }) => {
          await this.processMessage(message);
        },
        // Auto-commit offsets every 5 seconds
        autoCommit: {
          interval: 5000
        }
      });
    } catch (error) {
      console.error('❌ Consumer error:', error);
      process.exit(1);
    }
  }

  async processMessage(message) {
    const startTime = performance.now();
    let transaction = null;

    try {
      // Parse transaction JSON
      transaction = JSON.parse(message.value.toString());

      console.log(`\n📥 Processing transaction: ${transaction.id}`);

      // Evaluate with fraud engine
      const execution = await this.engine.evaluateTransaction(transaction);

      // Save to database
      await this.saveExecutionToDb(execution);

      // Produce verdict to output topic
      await this.produceVerdict(execution);

      // Produce audit event
      await this.produceAuditEvent(execution);

      // Update metrics
      this.updateMetrics(execution);

      const latency = performance.now() - startTime;
      console.log(
        `✅ [${execution.riskMetrics.verdict}] Score: ${execution.riskMetrics.finalScore}/100 | ` +
        `Latency: ${latency.toFixed(2)}ms`
      );

    } catch (error) {
      this.metrics.errors++;
      console.error(
        `❌ Error processing transaction ${transaction?.id || 'unknown'}:`,
        error.message
      );
    }
  }

  async saveExecutionToDb(execution) {
    const client = await this.pool.connect();

    try {
      await client.query('BEGIN');

      // Insert into pipeline_executions
      const ruleData = {};
      execution.rules.forEach(rule => {
        if (!rule.skipped) {
          ruleData[`rule_${rule.rule}_triggered`] = rule.triggered;
          ruleData[`rule_${rule.rule}_risk_signal`] = rule.riskSignal;
          ruleData[`rule_${rule.rule}_latency_ms`] = parseFloat(rule.latency);
          ruleData[`rule_${rule.rule}_index_used`] = rule.metadata?.indexUsed;
          ruleData[`rule_${rule.rule}_rows_examined`] = rule.metadata?.rowsExamined;
        }
      });

      const auditQuery = `
        INSERT INTO pipeline_executions (
          transaction_id,
          rule_1_triggered, rule_1_risk_signal, rule_1_latency_ms, rule_1_index_used, rule_1_rows_examined,
          rule_2_triggered, rule_2_risk_signal, rule_2_latency_ms, rule_2_index_used,
          rule_3_triggered, rule_3_risk_signal, rule_3_latency_ms, rule_3_index_used,
          rule_4_triggered, rule_4_risk_signal, rule_4_latency_ms, rule_4_index_used,
          rule_5_triggered, rule_5_risk_signal, rule_5_latency_ms, rule_5_index_used,
          early_exit, early_exit_reason,
          final_fraud_score, final_verdict, total_execution_ms
        ) VALUES (
          $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14,
          $15, $16, $17, $18, $19, $20, $21, $22, $23, $24, $25, $26, $27
        )
      `;

      const rule1 = execution.rules[0];
      const rule2 = execution.rules[1];
      const rule3 = execution.rules[2];
      const rule4 = execution.rules[3];
      const rule5 = execution.rules[4];

      await client.query(auditQuery, [
        execution.transactionId,
        rule1.triggered, rule1.riskSignal, parseFloat(rule1.latency), rule1.metadata?.indexUsed, rule1.metadata?.rowsExamined,
        rule2.triggered, rule2.riskSignal, parseFloat(rule2.latency), rule2.metadata?.indexUsed,
        rule3.triggered, rule3.riskSignal, rule3.latency ? parseFloat(rule3.latency) : null, rule3.metadata?.indexUsed,
        rule4.triggered, rule4.riskSignal, rule4.latency ? parseFloat(rule4.latency) : null, rule4.metadata?.indexUsed,
        rule5.triggered, rule5.riskSignal, rule5.latency ? parseFloat(rule5.latency) : null, rule5.metadata?.indexUsed,
        execution.earlyExit, execution.earlyExitReason || null,
        parseFloat(execution.riskMetrics.finalScore), execution.riskMetrics.verdict, parseFloat(execution.totalLatency)
      ]);

      // Update transaction with verdict
      await client.query(`
        UPDATE transactions 
        SET fraud_verdict = $1, fraud_score = $2, status = 'PROCESSED'
        WHERE id = $3
      `, [execution.riskMetrics.verdict, parseFloat(execution.riskMetrics.finalScore), execution.transactionId]);

      await client.query('COMMIT');
    } catch (error) {
      await client.query('ROLLBACK');
      throw error;
    } finally {
      client.release();
    }
  }

  async produceVerdict(execution) {
    const verdict = {
      executionId: execution.executionId,
      transactionId: execution.transactionId,
      timestamp: execution.timestamp.toISOString(),
      decision: execution.riskMetrics.verdict,
      riskScore: execution.riskMetrics.finalScore,
      rulesTriggered: execution.rules.filter(r => r.triggered && !r.skipped).length,
      action: this.getAction(execution.riskMetrics.verdict),
      earlyExit: execution.earlyExit
    };

    await this.producer.send({
      topic: this.verdictTopic,
      messages: [
        {
          key: execution.transactionId,
          value: JSON.stringify(verdict),
          headers: {
            'content-type': 'application/json',
            'decision': execution.riskMetrics.verdict
          }
        }
      ]
    });

    console.log(`  → Produced verdict to ${this.verdictTopic}`);
  }

  async produceAuditEvent(execution) {
    const auditEvent = {
      executionId: execution.executionId,
      transactionId: execution.transactionId,
      timestamp: execution.timestamp.toISOString(),
      rules: execution.rules.map(r => ({
        ruleNumber: r.rule,
        name: r.name,
        triggered: r.triggered,
        riskSignal: r.riskSignal,
        latency: r.latency,
        details: r.details,
        skipped: r.skipped
      })),
      riskMetrics: execution.riskMetrics,
      totalLatency: execution.totalLatency,
      earlyExit: execution.earlyExit
    };

    await this.producer.send({
      topic: this.auditTopic,
      messages: [
        {
          key: execution.transactionId,
          value: JSON.stringify(auditEvent),
          headers: {
            'content-type': 'application/json'
          }
        }
      ]
    });

    console.log(`  → Produced audit event to ${this.auditTopic}`);
  }

  getAction(verdict) {
    const actions = {
      'APPROVE': 'CHARGE_CARD_IMMEDIATELY',
      'REVIEW': 'HOLD_AND_NOTIFY_ANALYST',
      'BLOCK': 'DECLINE_AND_LOG_FRAUD_ALERT'
    };
    return actions[verdict] || 'UNKNOWN';
  }

  updateMetrics(execution) {
    this.metrics.processed++;

    switch (execution.riskMetrics.verdict) {
      case 'BLOCK':
        this.metrics.blocked++;
        break;
      case 'REVIEW':
        this.metrics.reviewed++;
        break;
      case 'APPROVE':
        this.metrics.approved++;
        break;
    }

    this.metrics.totalLatency += parseFloat(execution.totalLatency);
  }

  getMetrics() {
    return {
      ...this.metrics,
      avgLatency: this.metrics.processed > 0
        ? (this.metrics.totalLatency / this.metrics.processed).toFixed(2) + 'ms'
        : '0ms',
      blockRate: (this.metrics.blocked / this.metrics.processed * 100).toFixed(2) + '%'
    };
  }

  printMetrics() {
    const metrics = this.getMetrics();
    console.log('\n📊 FRAUD ENGINE METRICS');
    console.log('─'.repeat(60));
    console.log(`Total Processed:  ${metrics.processed}`);
    console.log(`Blocked:          ${metrics.blocked} (${(metrics.blocked/metrics.processed*100).toFixed(2)}%)`);
    console.log(`Reviewed:         ${metrics.reviewed} (${(metrics.reviewed/metrics.processed*100).toFixed(2)}%)`);
    console.log(`Approved:         ${metrics.approved} (${(metrics.approved/metrics.processed*100).toFixed(2)}%)`);
    console.log(`Errors:           ${metrics.errors}`);
    console.log(`Avg Latency:      ${metrics.avgLatency}`);
    console.log('─'.repeat(60));
  }

  async disconnect() {
    try {
      await this.consumer.disconnect();
      await this.producer.disconnect();
      await this.pool.end();
      console.log('\n✅ Disconnected from Kafka and database');
    } catch (error) {
      console.error('❌ Error during disconnect:', error.message);
    }
  }
}

// ============================================
// MAIN ENTRY POINT
// ============================================

async function main() {
  const consumer = new FraudDetectionConsumer({
    brokers: process.env.KAFKA_BROKERS?.split(',') || ['localhost:9093'],
    inputTopic: process.env.KAFKA_INPUT_TOPIC || 'transactions',
    verdictTopic: process.env.KAFKA_VERDICT_TOPIC || 'fraud-verdicts',
    auditTopic: process.env.KAFKA_AUDIT_TOPIC || 'fraud-audit',
    groupId: process.env.KAFKA_GROUP_ID || 'fraud-detection-group',
    dbHost: process.env.DB_HOST || 'localhost',
    dbPort: parseInt(process.env.DB_PORT) || 5432,
    dbName: process.env.DB_NAME || 'fraud_db',
    dbUser: process.env.DB_USER || 'postgres',
    dbPassword: process.env.DB_PASSWORD || 'fraud_password'
  });

  // Handle graceful shutdown
  process.on('SIGINT', async () => {
    console.log('\n\n🛑 Shutting down...');
    consumer.printMetrics();
    await consumer.disconnect();
    process.exit(0);
  });

  process.on('SIGTERM', async () => {
    console.log('\n\n🛑 Shutting down...');
    consumer.printMetrics();
    await consumer.disconnect();
    process.exit(0);
  });

  // Print metrics every 30 seconds
  setInterval(() => {
    console.log('\n');
    consumer.printMetrics();
  }, 30000);

  await consumer.start();
}

if (require.main === module) {
  main().catch(console.error);
}

module.exports = FraudDetectionConsumer;
