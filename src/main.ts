import type { NestExpressApplication } from '@nestjs/platform-express';
import { installHttpPolicy } from './http-policy';
import { NestFactory } from '@nestjs/core';
import { ConfigService } from '@nestjs/config';
import { DocumentBuilder, SwaggerModule } from '@nestjs/swagger';
import { AppModule } from './app.module';

async function bootstrap() {
  const app = await NestFactory.create<NestExpressApplication>(AppModule);
  if (process.env.CENTRAL_SERVICE === 'identity') {
    const adapter = '../authority.cjs';
    await (await import(adapter)).default.install(app);
  }
  const configService = app.get(ConfigService);
  const mode = configService.get<string>('NODE_ENV') ?? 'development';
  if (!['development', 'test', 'production'].includes(mode))
    throw new Error('Unsupported NODE_ENV');

  const port = configService.get<string>('PORT') ?? '3000';
  if (!/^\d+$/.test(port) || Number(port) < 1 || Number(port) > 65535) {
    await app.close();
    throw new Error('PORT must be an integer from 1 to 65535');
  }
  const webOrigin = configService.get<string>('WEB_APP_ORIGIN');
  if (webOrigin) {
    const origin = URL.canParse(webOrigin) ? new URL(webOrigin) : null;
    if (
      !origin ||
      !['http:', 'https:'].includes(origin.protocol) ||
      (configService.get<string>('NODE_ENV') === 'production' &&
        origin.protocol !== 'https:') ||
      origin.origin !== webOrigin
    ) {
      await app.close();
      throw new Error(
        'WEB_APP_ORIGIN must be an HTTP or HTTPS origin without a path',
      );
    }
  }
  installHttpPolicy(app, mode, webOrigin);
  app.useBodyParser('json', { limit: '100kb' });
  app.useBodyParser('urlencoded', { limit: '100kb', extended: true });
  app.enableShutdownHooks();
  if (configService.get<string>('NODE_ENV') === 'development') {
    const config = new DocumentBuilder()
      .setTitle('TeaLeaf Field Scout Identity')
      .setVersion('1')
      .addBearerAuth()
      .build();
    SwaggerModule.setup('api/docs', app, () =>
      SwaggerModule.createDocument(app, config),
    );
  }
  await app.listen(
    Number(port),
    process.env.CENTRAL_SERVICE === 'identity' ? '0.0.0.0' : '127.0.0.1',
  );
}
void bootstrap();
