import { ApiOkResponse, ApiServiceUnavailableResponse } from '@nestjs/swagger';
import { Controller, Get, ServiceUnavailableException } from '@nestjs/common';

import { HealthService } from './health.service';

@Controller('api/v1/health')
export class HealthController {
  constructor(private readonly healthService: HealthService) {}

  @Get() live() {
    return { status: 'healthy' };
  }
  @Get('database')
  @ApiOkResponse()
  @ApiServiceUnavailableResponse({
    description: 'Database readiness query failed',
    schema: {
      type: 'object',
      required: ['status', 'database'],
      properties: {
        status: { type: 'string', enum: ['unhealthy'] },
        database: { type: 'string', enum: ['disconnected'] },
      },
    },
  })
  async checkDatabase() {
    try {
      await this.healthService.checkDatabase();

      return {
        status: 'healthy',
        database: 'connected',
      };
    } catch {
      throw new ServiceUnavailableException({
        status: 'unhealthy',
        database: 'disconnected',
      });
    }
  }
}
