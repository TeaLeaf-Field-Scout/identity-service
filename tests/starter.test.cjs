const { test } = require('node:test');
const assert = require('node:assert/strict');
const { NestFactory } = require('@nestjs/core');
const { AppModule } = require('../dist/app.module.js');

test('the starter responds on GET /', async (t) => {
  const app = await NestFactory.create(AppModule, { logger: false });
  t.after(() => app.close());
  await app.listen(0, '127.0.0.1');
  const response = await fetch(await app.getUrl(), {
    headers: { connection: 'close' },
  });
  assert.equal(response.status, 200);
  assert.equal(await response.text(), 'Hello World!');
});
