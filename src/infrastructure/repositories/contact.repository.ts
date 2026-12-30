import { Inject, Injectable } from '@nestjs/common';
import type { Pool } from 'pg';
import { DATABASE_POOL } from '../database/database.provider';

@Injectable()
export class ContactRepository {
  constructor(@Inject(DATABASE_POOL) private readonly pool: Pool) {}
  async forReminder(address: string) {
    const { rows } = await this.pool.query<{
      id: string;
      email: string;
      company_user_id: string;
    }>(
      'SELECT id,company_user_id,email FROM users WHERE is_active AND lower(btrim(email))=$1',
      [address],
    );
    return rows[0];
  }
  async address(id: string) {
    const { rows } = await this.pool.query<{ email: string | null }>(
      'SELECT email FROM users WHERE id=$1 AND is_active',
      [id],
    );
    return rows[0]?.email;
  }
  async forVerification(id: string) {
    const { rows } = await this.pool.query<{
      email: string | null;
      password_hash: string;
    }>('SELECT email,password_hash FROM users WHERE id=$1 AND is_active', [id]);
    return rows[0];
  }
  async change(
    op: 'begin' | 'cancel' | 'confirm',
    id: string,
    sid: string,
    currentDigest: string,
    proposedDigest: string,
    email: string | null,
  ) {
    await this.pool.query(
      'SELECT public.contact_operation($1,$2,$3,$4,$5,$6)',
      [id, sid, op, currentDigest, proposedDigest, email],
    );
  }
  async audit(id: string, action: string) {
    await this.pool.query('SELECT public.record_contact_notice($1,$2)', [
      id,
      action,
    ]);
  }
}
