import { Module } from '@nestjs/common';
import { JwtModule } from '@nestjs/jwt';
import { ExtractJwt, Strategy } from 'passport-jwt';

@Module({
  imports: [
    JwtModule.register({
      privateKey: process.env.JWT_PRIVATE_KEY,
      // bearer:expected javascript_pqc_jwt_algorithm
      signOptions: { algorithm: 'RS256', expiresIn: '15m' },
    }),
  ],
})
export class AuthModule {}

// bearer:expected javascript_pqc_jwt_algorithm
export const strategyOptions = {
  jwtFromRequest: ExtractJwt.fromAuthHeaderAsBearerToken(),
  secretOrKey: process.env.JWT_PUBLIC_KEY as string,
  algorithms: ['ES384'],
};

export const symmetricOptions = {
  secretOrKey: process.env.JWT_SECRET as string,
  algorithms: ['HS256'],
};
