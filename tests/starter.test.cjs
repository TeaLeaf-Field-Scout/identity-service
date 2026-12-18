const { test } = require('node:test');
const assert = require('node:assert/strict');
const { Test } = require('@nestjs/testing');
const { AppController } = require('../dist/app.controller.js');
const { AppService } = require('../dist/app.service.js');

void test('the starter responds on GET /', async (t) => {
  const moduleRef = await Test.createTestingModule({
    controllers: [AppController],
    providers: [AppService],
  }).compile();
  const app = moduleRef.createNestApplication();
  t.after(() => app.close());
  await app.listen(0, '127.0.0.1');
  const response = await fetch(await app.getUrl(), {
    headers: { connection: 'close' },
  });
  assert.equal(response.status, 200);
  assert.equal(await response.text(), 'Hello World!');
});
