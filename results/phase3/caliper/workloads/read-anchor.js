'use strict';

const { WorkloadModuleBase } = require('@hyperledger/caliper-core');

class ReadAnchorWorkload extends WorkloadModuleBase {
    async submitTransaction() {
        return this.sutAdapter.sendRequests({
            contractId: 'phantomtrace',
            contractFunction: 'Anchor:GetAnchor',
            contractArguments: ['web-01:0000000001'],
            invokerMspId: 'Org2MSP',
            invokerIdentity: 'investigator',
            readOnly: true
        });
    }
}

module.exports.createWorkloadModule =
    () => new ReadAnchorWorkload();
