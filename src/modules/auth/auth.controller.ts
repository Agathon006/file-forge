import {
  Body,
  Controller,
  HttpCode,
  HttpStatus,
  Post,
  Res,
} from '@nestjs/common';
import type { FastifyReply } from 'fastify';

import { ConfigService } from '@/core/config/config.service';
import { AuthService } from './auth.service';
import { AuthTokens } from './auth.types';
import { LoginDto } from './dto/login.dto';
import { RegisterDto } from './dto/register.dto';

@Controller('auth')
export class AuthController {
  constructor(
    private readonly authService: AuthService,
    private readonly config: ConfigService,
  ) {}

  @Post('register')
  register(@Body() dto: RegisterDto) {
    return this.authService.register(dto);
  }

  @Post('login')
  @HttpCode(HttpStatus.OK)
  async login(
    @Body() dto: LoginDto,
    @Res({ passthrough: true }) reply: FastifyReply,
  ) {
    const tokens = await this.authService.login(dto);
    this.setAuthCookies(reply, tokens);
    return { success: true };
  }

  private setAuthCookies(reply: FastifyReply, tokens: AuthTokens) {
    const base = {
      httpOnly: true,
      secure: this.config.get('NODE_ENV') === 'production',
      sameSite: 'lax' as const,
    };

    reply.setCookie('access_token', tokens.accessToken, {
      ...base,
      path: '/',
      expires: tokens.accessExpiresAt,
    });
    reply.setCookie('refresh_token', tokens.refreshToken, {
      ...base,
      path: '/auth',
      expires: tokens.refreshExpiresAt,
    });
  }
}
