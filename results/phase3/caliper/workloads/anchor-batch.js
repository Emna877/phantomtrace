'use strict';

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { WorkloadModuleBase } = require('@hyperledger/caliper-core');

class AnchorBatchWorkload extends WorkloadModuleBase {
    async submitTransaction() {
        const dir = path.join(__dirname, '..', 'secrets');

        const sourceId = fs.readFileSync(
            path.join(dir, 'anchor_source_id.txt'),
            'utf8'
        ).trim();

        const privateKey = fs.readFileSync(
            path.join(dir, 'anchor_signing.pem')
        );

        const publicKey = fs.readFileSync(
            path.join(dir, 'anchor_signing_public.pem')
        );

        const batch = 1;
        const first = 1;
        const last = 1;
        const previousRoot = '0'.repeat(64);

        const collectedAt = new Date()
            .toISOString()
            .replace(/\.\d{3}Z$/, 'Z');

        const event =
            `${collectedAt} INFO source=${sourceId} ` +
            'event=1 action=caliper-anchor-test';

        const merkleRoot = crypto
            .createHash('sha256')
            .update(Buffer.concat([
                Buffer.from([0x00]),
                Buffer.from(event, 'utf8')
            ]))
            .digest('hex');

        const message = [
            sourceId,
            batch,
            first,
            last,
            merkleRoot,
            previousRoot,
            collectedAt
        ].join('|');

        const signatureBytes = crypto.sign(
            'sha256',
            Buffer.from(message, 'utf8'),
            { key: privateKey, dsaEncoding: 'der' }
        );

        const valid = crypto.verify(
            'sha256',
            Buffer.from(message, 'utf8'),
            publicKey,
            signatureBytes
        );

        if (!valid) {
            throw new Error('Local signature verification failed');
        }

        return this.sutAdapter.sendRequests({
            contractId: 'phantomtrace',
            contractFunction: 'Anchor:AnchorBatch',
            contractArguments: [
                sourceId,
                String(batch),
                String(first),
                String(last),
                merkleRoot,
                previousRoot,
                collectedAt,
                signatureBytes.toString('hex')
            ],
            invokerMspId: 'Org1MSP',
            invokerIdentity: 'collector',
            readOnly: false
        });
    }
}

module.exports.createWorkloadModule =
    () => new AnchorBatchWorkload();
