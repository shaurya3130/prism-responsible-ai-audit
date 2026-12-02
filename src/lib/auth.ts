import { betterAuth } from "better-auth";
import { drizzleAdapter } from "@better-auth/drizzle-adapter";
import { db } from "@/db";
import * as schema from "@/db/schema";

export const auth = db
  ? betterAuth({
      database: drizzleAdapter(db, {
        provider: "pg",
        schema,
      }),
      secret:
        process.env.BETTER_AUTH_SECRET ||
        "prism_dev_fallback_secret_change_in_production_32chars",
      baseURL: process.env.BETTER_AUTH_URL || "http://localhost:3000",
      emailAndPassword: {
        enabled: true,
        minPasswordLength: 8,
      },
      socialProviders:
        process.env.GOOGLE_CLIENT_ID && process.env.GOOGLE_CLIENT_SECRET
          ? {
              google: {
                clientId: process.env.GOOGLE_CLIENT_ID,
                clientSecret: process.env.GOOGLE_CLIENT_SECRET,
              },
            }
          : undefined,
    })
  : null;
