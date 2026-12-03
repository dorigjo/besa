import { once } from 'node:events';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { runInNewContext } from 'node:vm';
import { test } from 'node:test';
import followRedirects from 'follow-redirects';

const { http } = followRedirects;

async function listen(server) {
	server.listen(0, '127.0.0.1');
	await once(server, 'listening');
	return server.address().port;
}

async function close(server) {
	server.closeAllConnections?.();
	if (server.listening) await new Promise((resolve, reject) => server.close((error) => (error ? reject(error) : resolve())));
}

async function redirectedHeaders(headers, sensitiveHeaders) {
	let received;
	let initial;
	const target = createServer((request, response) => {
		received = request.headers;
		response.end('ok');
	});
	const targetPort = await listen(target);
	const source = createServer((request, response) => {
		initial = request.headers;
		response.writeHead(302, { Location: `http://127.0.0.1:${targetPort}/target` });
		response.end();
	});
	const sourcePort = await listen(source);

	try {
		await new Promise((resolve, reject) => {
			const request = http.get(
				{
					hostname: '127.0.0.1',
					port: sourcePort,
					path: '/',
					headers,
					sensitiveHeaders,
					maxRedirects: 1,
				},
				(response) => {
					response.resume();
					response.once('end', resolve);
				},
			);
			request.once('error', reject);
			request.setTimeout(3000, () => request.destroy(new Error('loopback redirect timed out')));
		});
		return { initial, received };
	} finally {
		await Promise.all([close(source), close(target)]);
	}
}

test('cross-origin redirects strip standard and configured credentials', async () => {
	const { initial, received } = await redirectedHeaders(
		{ authorization: 'synthetic-bearer', cookie: 'synthetic-cookie', 'x-api-key': 'synthetic-api-key' },
		['x-api-key'],
	);
	assert.equal(initial.authorization, 'synthetic-bearer');
	assert.equal(initial.cookie, 'synthetic-cookie');
	assert.equal(initial['x-api-key'], 'synthetic-api-key');
	assert.equal(received.authorization, undefined);
	assert.equal(received.cookie, undefined);
	assert.equal(received['x-api-key'], undefined);
});

test('cross-origin redirects strip sensitive credentials from array-form headers', async () => {
	const { initial, received } = await redirectedHeaders(
		['Authorization', 'synthetic-bearer', 'Cookie', 'synthetic-cookie', 'X-Api-Key', 'synthetic-api-key'],
		['x-api-key'],
	);
	assert.equal(initial.authorization, 'synthetic-bearer');
	assert.equal(initial.cookie, 'synthetic-cookie');
	assert.equal(initial['x-api-key'], 'synthetic-api-key');
	assert.equal(received.authorization, undefined);
	assert.equal(received.cookie, undefined);
	assert.equal(received['x-api-key'], undefined);
});

test('cross-origin redirects honor cross-realm sensitiveHeaders arrays', async () => {
	const sensitiveHeaders = runInNewContext('["x-api-key"]');
	const { initial, received } = await redirectedHeaders({ 'x-api-key': 'synthetic-api-key' }, sensitiveHeaders);
	assert.equal(initial['x-api-key'], 'synthetic-api-key');
	assert.equal(received['x-api-key'], undefined);
});
