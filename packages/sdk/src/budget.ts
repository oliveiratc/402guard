export interface BudgetConfig {
  maxPerCallAtomic?: string | undefined;
  maxPerHourAtomic?: string | undefined;
  maxPerDayAtomic?: string | undefined;
  now?: (() => number) | undefined;
}

export interface BudgetEntry {
  timestamp: number;
  amount: bigint;
}

export type BudgetCheckResult =
  | { ok: true }
  | { ok: false; message: string };

export type BudgetReservation =
  | { ok: true; release: () => void }
  | { ok: false; message: string };

const HOUR_MS = 3_600_000;
const DAY_MS = 86_400_000;

function parseAtomic(value: string | undefined): bigint | undefined {
  if (value === undefined) {
    return undefined;
  }
  if (!/^\d+$/.test(value)) {
    throw new Error(`Valor atômico inválido no orçamento: "${value}".`);
  }
  return BigInt(value);
}

/**
 * Controla limites rígidos (hard caps) locais por chamada, hora e dia.
 * Como a verificação e reserva ocorrem de forma síncrona (antes de qualquer await),
 * impede estouro de teto em chamadas concorrentes no mesmo processo.
 */
export class BudgetTracker {
  private readonly maxPerCall: bigint | undefined;
  private readonly maxPerHour: bigint | undefined;
  private readonly maxPerDay: bigint | undefined;
  private readonly now: () => number;
  private entries: BudgetEntry[] = [];

  constructor(config: BudgetConfig = {}) {
    this.maxPerCall = parseAtomic(config.maxPerCallAtomic);
    this.maxPerHour = parseAtomic(config.maxPerHourAtomic);
    this.maxPerDay = parseAtomic(config.maxPerDayAtomic);
    this.now = config.now ?? (() => Date.now());
  }

  private prune(currentTime: number): void {
    const cutoff = currentTime - DAY_MS;
    this.entries = this.entries.filter((entry) => entry.timestamp > cutoff);
  }

  private sumWindow(windowMs: number, currentTime: number): bigint {
    const cutoff = currentTime - windowMs;
    let total = 0n;
    for (const entry of this.entries) {
      if (entry.timestamp > cutoff) {
        total += entry.amount;
      }
    }
    return total;
  }

  public check(amountAtomic: string): BudgetCheckResult {
    const amount = parseAtomic(amountAtomic);
    if (amount === undefined) {
      return { ok: false, message: 'Valor de cobrança ausente.' };
    }

    const currentTime = this.now();
    this.prune(currentTime);

    if (this.maxPerCall !== undefined && amount > this.maxPerCall) {
      return {
        ok: false,
        message: `Cobrança (${amountAtomic}) excede maxPerCallAtomic (${this.maxPerCall.toString()}).`,
      };
    }

    if (this.maxPerHour !== undefined) {
      const hourTotal = this.sumWindow(HOUR_MS, currentTime);
      if (hourTotal + amount > this.maxPerHour) {
        return {
          ok: false,
          message: `Cobrança (${amountAtomic}) excederia maxPerHourAtomic (${this.maxPerHour.toString()}); gasto atual: ${hourTotal.toString()}.`,
        };
      }
    }

    if (this.maxPerDay !== undefined) {
      const dayTotal = this.sumWindow(DAY_MS, currentTime);
      if (dayTotal + amount > this.maxPerDay) {
        return {
          ok: false,
          message: `Cobrança (${amountAtomic}) excederia maxPerDayAtomic (${this.maxPerDay.toString()}); gasto atual: ${dayTotal.toString()}.`,
        };
      }
    }

    return { ok: true };
  }

  /**
   * Reserva atomicamente o valor antes de acionar o callback de assinatura.
   * Caso a assinatura/pagamento falhe, chame release() para desfazer a reserva.
   */
  public reserve(amountAtomic: string): BudgetReservation {
    const check = this.check(amountAtomic);
    if (!check.ok) {
      return check;
    }

    const entry: BudgetEntry = {
      timestamp: this.now(),
      amount: BigInt(amountAtomic),
    };
    this.entries.push(entry);

    let released = false;
    return {
      ok: true,
      release: () => {
        if (released) {
          return;
        }
        released = true;
        const idx = this.entries.indexOf(entry);
        if (idx !== -1) {
          this.entries.splice(idx, 1);
        }
      },
    };
  }
}
