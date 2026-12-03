/**
 * Provider adapters isolate endpoint-specific behavior from AI analysis.
 * Add future providers (including local Ollama) here; never fall back between providers implicitly.
 */
export type AiProviderId = 'groq' | 'openrouter';

export interface AiProviderAdapter {
  readonly id: AiProviderId;
  readonly baseUrl: string;
  readonly secretKey: string;
  readonly defaultModel: string;
  readonly extraBody?: Readonly<Record<string, unknown>>;
}

export const AI_PROVIDER_ADAPTERS: Readonly<Record<AiProviderId, AiProviderAdapter>> = {
  groq: {
    id: 'groq',
    baseUrl: 'https://api.groq.com/openai/v1',
    secretKey: 'batats.ai.groq.apiKey',
    defaultModel: 'openai/gpt-oss-120b',
  },
  openrouter: {
    id: 'openrouter',
    baseUrl: 'https://openrouter.ai/api/v1',
    secretKey: 'batats.ai.openrouter.apiKey',
    defaultModel: 'baidu/ernie-5.5-flash-preview:free',
    extraBody: { provider: { require_parameters: true } },
  },
};
