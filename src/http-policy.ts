import type { INestApplication } from '@nestjs/common';
import type { Request, Response, NextFunction } from 'express';
import { randomUUID } from 'node:crypto';
export function installHttpPolicy(
  app: INestApplication,
  mode: string,
  webOrigin?: string,
) {
  (app.getHttpAdapter().getInstance() as import('express').Express).disable(
    'x-powered-by',
  );
  app.use((_req: Request, res: Response, next: NextFunction) => {
    const supplied = _req.get('X-Correlation-Id');
    res.setHeader(
      'X-Correlation-Id',
      supplied &&
        /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/i.test(
          supplied,
        )
        ? supplied
        : randomUUID(),
    );
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('Cache-Control', 'no-store');
    if (mode === 'production' && !_req.secure) {
      res.status(403).json({ message: 'HTTPS required' });
      return;
    }
    next();
  });
  if (webOrigin) {
    app.enableCors({
      origin: (
        requestOrigin: string | undefined,
        callback: (error: Error | null, allowed: boolean) => void,
      ) => callback(null, requestOrigin === webOrigin),
      exposedHeaders: ['X-Correlation-Id'],
      methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
      allowedHeaders: ['Content-Type', 'Authorization', 'X-Correlation-Id'],
    });
  }
}
