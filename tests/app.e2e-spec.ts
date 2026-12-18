import { Test, TestingModule } from '@nestjs/testing';
import { INestApplication } from '@nestjs/common';
import request from 'supertest';
import { App } from 'supertest/types';
import { AppModule } from '../src/app.module';
import {
  DATABASE,
  DATABASE_POOL,
} from '../src/infrastructure/database/database.provider';

describe('Application HTTP endpoints (e2e)', () => {
  let app: INestApplication<App>;
  const execute = jest.fn<Promise<unknown>, [unknown]>();

  beforeEach(async () => {
    execute.mockReset();
    const moduleFixture: TestingModule = await Test.createTestingModule({
      imports: [AppModule],
    })
      .overrideProvider(DATABASE_POOL)
      .useValue({ end: jest.fn().mockResolvedValue(undefined) })
      .overrideProvider(DATABASE)
      .useValue({ execute })
      .compile();

    app = moduleFixture.createNestApplication();
    await app.init();
  });

  it('reports database readiness after a successful query', async () => {
    execute.mockResolvedValueOnce({ rows: [{ '?column?': 1 }] });
    await request(app.getHttpServer())
      .get('/api/v1/health/database')
      .expect(200)
      .expect({ status: 'healthy', database: 'connected' });
    expect(execute).toHaveBeenCalledTimes(1);
  });

  it('returns a sanitized 503 when the database query fails', async () => {
    execute.mockRejectedValueOnce(new Error('private database error'));
    await request(app.getHttpServer())
      .get('/api/v1/health/database')
      .expect(503)
      .expect({ status: 'unhealthy', database: 'disconnected' });
    expect(execute).toHaveBeenCalledTimes(1);
  });

  it('/ (GET)', () => {
    return request(app.getHttpServer())
      .get('/')
      .expect(200)
      .expect('Hello World!');
  });

  afterEach(async () => {
    await app.close();
  });
});
