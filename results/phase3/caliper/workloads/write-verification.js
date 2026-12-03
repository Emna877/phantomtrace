'use strict';

const { WorkloadModuleBase } = require('@hyperledger/caliper-core');

class WriteVerificationWorkload extends WorkloadModuleBase {
    constructor() {
        super();
        this.counter = 0;
    }

    async submitTransaction() {
        this.counter++;

        // Unique ID avoids duplicate-verification errors.
        const verificationId =
            `caliper-${Date.now()}-${this.workerIndex}-${this.counter}`;

        return this.sutAdapter.sendRequests({
            contractId: 'phantomtrace',
            contractFunction: 'Verification:RecordVerification',
            contractArguments: [
                verificationId,
                'caliper-write-test',
                'web-01:0000000001',
                '0'.repeat(64),
                'false'
            ],
            invokerMspId: 'Org2MSP',
            invokerIdentity: 'investigator',
            readOnly: false
        });
    }
}

module.exports.createWorkloadModule =
    () => new WriteVerificationWorkload();
