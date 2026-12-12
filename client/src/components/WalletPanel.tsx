import { useEffect, useState } from 'react';
import { ArrowDownLeft, ArrowLeft, ArrowUpRight, Clock } from 'lucide-react';
import { apiRequest, formatNgn, formatRelativeTime, type WalletInfo, type WalletTransaction } from '../api';
import { Dropdown } from './Dropdown';

interface WalletPanelProps {
  onBack?: () => void;
  onToast: (msg: string, isError?: boolean) => void;
}

const DEPOSIT_CHANNELS = [
  { value: 'Bank Transfer (NIP)', label: 'Bank Transfer (NIP)' },
  { value: 'Virtual Account', label: 'Dedicated Virtual Account' },
  { value: 'USSD (*737# / *901#)', label: 'USSD (*737# / *901#)' },
  { value: 'Paystack Transfer', label: 'Paystack Transfer' },
];

const NIGERIAN_BANKS = [
  { value: 'GTBank', label: 'GTBank' },
  { value: 'Access Bank', label: 'Access Bank' },
  { value: 'Zenith Bank', label: 'Zenith Bank' },
  { value: 'Kuda Bank', label: 'Kuda Bank' },
  { value: 'OPay', label: 'OPay' },
  { value: 'Moniepoint', label: 'Moniepoint' },
  { value: 'UBA', label: 'UBA' },
  { value: 'First Bank', label: 'First Bank' },
];

const QUICK_AMOUNTS = [10000, 25000, 50000, 100000];

export function WalletPanel({ onBack, onToast }: WalletPanelProps) {
  const [wallet, setWallet] = useState<WalletInfo | null>(null);
  const [transactions, setTransactions] = useState<WalletTransaction[]>([]);
  const [loading, setLoading] = useState(true);
  const [modal, setModal] = useState<'deposit' | 'withdraw' | null>(null);
  const [busy, setBusy] = useState(false);

  const [depAmount, setDepAmount] = useState('25000');
  const [depChannel, setDepChannel] = useState('Bank Transfer (NIP)');

  const [wdrAmount, setWdrAmount] = useState('20000');
  const [wdrBank, setWdrBank] = useState('GTBank');
  const [wdrAccountNum, setWdrAccountNum] = useState('');
  const [wdrAccountName, setWdrAccountName] = useState('');

  const loadWallet = async (silent = false) => {
    if (!silent) setLoading(true);
    try {
      const res = await apiRequest<{ wallet: WalletInfo; transactions: WalletTransaction[] }>('/api/wallet');
      setWallet(res.wallet);
      setTransactions(res.transactions);
      if (res.wallet.bank_name) setWdrBank(res.wallet.bank_name);
      if (res.wallet.account_name) setWdrAccountName(res.wallet.account_name);
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Unable to load wallet.', true);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadWallet();
    // Returning from Paystack checkout: confirm the payment, then clean the URL.
    const params = new URLSearchParams(window.location.search);
    const ref = params.get('reference');
    if (ref && params.get('wallet')) {
      apiRequest<{ status: string; amountNgn: number }>(`/api/paystack/verify/${encodeURIComponent(ref)}`)
        .then(async (r) => {
          await loadWallet(true);
          if (r.status === 'COMPLETED') onToast(`Added ${formatNgn(r.amountNgn)} to your wallet`);
          else if (r.status === 'FAILED') onToast('Payment was not completed.', true);
          else onToast('Payment is still processing. Your balance will update shortly.');
        })
        .catch(() => undefined);
      window.history.replaceState({}, '', window.location.pathname);
    }
  }, []);

  const handleDeposit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      const amountNgn = Number(depAmount);
      const res = await apiRequest<{ authorizationUrl: string; reference: string }>('/api/paystack/initialize', {
        method: 'POST',
        body: { amountNgn },
      });
      // Hand off to Paystack's hosted checkout; we verify on return.
      window.location.href = res.authorizationUrl;
      return;
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Deposit failed.', true);
    } finally {
      setBusy(false);
    }
  };

  const handleWithdraw = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      const amountNgn = Number(wdrAmount);
      const res = await apiRequest<{ reference: string }>('/api/wallet/withdraw', {
        method: 'POST',
        body: {
          amountNgn,
          bankName: wdrBank,
          accountNumber: wdrAccountNum.trim(),
          accountName: wdrAccountName.trim(),
        },
      });
      setModal(null);
      setWdrAccountNum('');
      await loadWallet(true);
      onToast(`Withdrawal of ${formatNgn(amountNgn)} to ${wdrBank} is processing (${res.reference})`);
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Withdrawal failed.', true);
    } finally {
      setBusy(false);
    }
  };

  const handleReleasePending = async () => {
    setBusy(true);
    try {
      const res = await apiRequest<{ released: number }>('/api/wallet/release-pending', { method: 'POST' });
      await loadWallet(true);
      onToast(`Released ${formatNgn(res.released)} to available balance.`);
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Could not release pending balance.', true);
    } finally {
      setBusy(false);
    }
  };

  if (loading && !wallet) {
    return (
      <div aria-busy="true" aria-label="Loading wallet">
        <div className="row" style={{ padding: '12px 14px', borderBottom: '1px solid var(--border-hairline)', gap: 12 }}>
          <div className="boo-skeleton" style={{ width: 32, height: 32, borderRadius: '50%' }} />
          <div className="boo-skeleton" style={{ width: 72, height: 20, borderRadius: 6 }} />
        </div>
        <div className="wallet-hero">
          <div className="boo-skeleton" style={{ width: 104, height: 13, borderRadius: 6, marginBottom: 10 }} />
          <div className="boo-skeleton" style={{ width: 196, height: 36, borderRadius: 8, marginBottom: 12 }} />
          <div className="boo-skeleton" style={{ width: 120, height: 14, borderRadius: 6, marginBottom: 18 }} />
          <div style={{ display: 'flex', gap: 10 }}>
            <div className="boo-skeleton" style={{ flex: 1, height: 42, borderRadius: 999 }} />
            <div className="boo-skeleton" style={{ flex: 1, height: 42, borderRadius: 999 }} />
          </div>
        </div>
        {[0, 1, 2].map((i) => (
          <div key={i} className="row-between" style={{ padding: '14px 16px', borderBottom: '1px solid var(--border-hairline)' }}>
            <div>
              <div className="boo-skeleton" style={{ width: 132, height: 14, borderRadius: 6, marginBottom: 6 }} />
              <div className="boo-skeleton" style={{ width: 88, height: 12, borderRadius: 6 }} />
            </div>
            <div className="boo-skeleton" style={{ width: 74, height: 16, borderRadius: 6 }} />
          </div>
        ))}
      </div>
    );
  }

  return (
    <div>
      <div
        className="row"
        style={{
          padding: '12px 14px',
          borderBottom: '1px solid var(--border-hairline)',
          gap: 12,
        }}
      >
        {onBack && (
          <button
            id="btn-wallet-back"
            type="button"
            className="btn btn-ghost btn-icon"
            aria-label="Back"
            onClick={onBack}
          >
            <ArrowLeft size={20} />
          </button>
        )}
        <h1 className="page-title" style={{ margin: 0 }}>Wallet</h1>
      </div>

      {/* Clean White Fintech Balance Display */}
      <div className="wallet-hero">
        <div className="muted" style={{ fontSize: 13 }}>Available balance</div>
        <div className="wallet-amount">{formatNgn(wallet?.available_balance_ngn ?? 0)}</div>

        <div className="row" style={{ fontSize: 13, color: 'var(--ink-secondary)', gap: 8, flexWrap: 'wrap' }}>
          <span className="tabular">
            {formatNgn(wallet?.pending_balance_ngn ?? 0)} pending
          </span>
          {(wallet?.pending_balance_ngn ?? 0) > 0 && (
            <button
              id="btn-release-escrow"
              type="button"
              className="link-inline"
              style={{ color: 'var(--safe-emerald)', fontSize: 13 }}
              disabled={busy}
              onClick={handleReleasePending}
            >
              Release now
            </button>
          )}
        </div>

        <div className="grid-2" style={{ marginTop: 18 }}>
          <button id="btn-open-deposit" className="btn btn-primary" onClick={() => setModal('deposit')}>
            Add money
          </button>
          <button id="btn-open-withdraw" className="btn btn-secondary" onClick={() => setModal('withdraw')}>
            Withdraw
          </button>
        </div>

        {wallet?.bank_name && (
          <div className="muted" style={{ fontSize: 12.5, marginTop: 14 }}>
            Payout account: <strong style={{ color: 'var(--ink-primary)' }}>{wallet.bank_name}</strong> · •••• {wallet.account_last4}
          </div>
        )}
      </div>

      {/* Activity */}
      <div>
        <div className="section-heading" style={{ padding: '14px 16px 4px', margin: 0 }}>
          Activity
        </div>
        {transactions.length === 0 ? (
          <div className="section-pad muted" style={{ fontSize: 13.5 }}>No transactions yet.</div>
        ) : (
          transactions.map((tx) => {
            const isCredit =
              tx.type === 'DEPOSIT' ||
              tx.type === 'ESCROW_RELEASE' ||
              tx.type === 'ESCROW_REFUND' ||
              tx.type === 'TRANSFER_IN';
            const isPending = tx.status === 'PENDING';
            return (
              <div key={tx.id} className="list-row">
                <div className="row-between" style={{ alignItems: 'flex-start', gap: 12 }}>
                  <div className="row" style={{ alignItems: 'flex-start', gap: 10, minWidth: 0 }}>
                    <div
                      style={{
                        width: 32,
                        height: 32,
                        borderRadius: '50%',
                        background: 'var(--bg-subtle)',
                        color: isPending ? 'var(--warn-amber)' : isCredit ? 'var(--safe-emerald)' : 'var(--ink-secondary)',
                        display: 'grid',
                        placeItems: 'center',
                        flexShrink: 0,
                      }}
                    >
                      {isPending ? <Clock size={14} /> : isCredit ? <ArrowDownLeft size={15} /> : <ArrowUpRight size={15} />}
                    </div>
                    <div style={{ minWidth: 0 }}>
                      <div style={{ fontWeight: 500, fontSize: 14, wordBreak: 'break-word' }}>{tx.description}</div>
                      <div className="muted" style={{ fontSize: 12, marginTop: 2 }}>
                        {tx.channel} · {tx.reference}
                      </div>
                    </div>
                  </div>
                  <div style={{ textAlign: 'right', flexShrink: 0 }}>
                    <div
                      className="tabular"
                      style={{
                        fontWeight: 600,
                        fontSize: 14,
                        color: isPending ? 'var(--warn-amber)' : isCredit ? 'var(--safe-emerald)' : 'var(--ink-primary)',
                        whiteSpace: 'nowrap',
                      }}
                    >
                      {isPending ? '' : isCredit ? '+' : '-'}{formatNgn(tx.amount_ngn)}
                    </div>
                    <div className="muted" style={{ fontSize: 11.5, marginTop: 2 }}>
                      {isPending ? 'Pending' : formatRelativeTime(tx.created_at)}
                    </div>
                  </div>
                </div>
              </div>
            );
          })
        )}
      </div>

      {/* Add Money Modal */}
      {modal === 'deposit' && (
        <div className="modal-backdrop" onClick={() => setModal(null)}>
          <div className="modal-sheet" onClick={(e) => e.stopPropagation()}>
            <h2 style={{ fontSize: 17, fontWeight: 600, marginBottom: 14 }}>Add money</h2>
            <form className="form-stack" onSubmit={handleDeposit} autoComplete="off">
              <div className="field">
                <label>Method</label>
                <Dropdown
                  id="dd-deposit-channel"
                  value={depChannel}
                  options={DEPOSIT_CHANNELS}
                  onChange={setDepChannel}
                />
              </div>
              <div className="field">
                <label htmlFor="input-dep-amount">Amount (NGN)</label>
                <input
                  id="input-dep-amount"
                  className="input tabular"
                  type="number"
                  min={1000}
                  step={500}
                  value={depAmount}
                  onChange={(e) => setDepAmount(e.target.value)}
                  required
                />
              </div>
              <div className="row-wrap" style={{ gap: 6 }}>
                {QUICK_AMOUNTS.map((amt) => (
                  <button
                    key={amt}
                    type="button"
                    className={`btn btn-sm ${Number(depAmount) === amt ? 'btn-primary' : 'btn-secondary'}`}
                    onClick={() => setDepAmount(String(amt))}
                  >
                    {formatNgn(amt)}
                  </button>
                ))}
              </div>
              <div className="grid-2" style={{ marginTop: 6 }}>
                <button type="button" className="btn btn-secondary" onClick={() => setModal(null)}>Cancel</button>
                <button id="btn-confirm-deposit" type="submit" className="btn btn-primary" disabled={busy}>
                  {busy ? 'Processing…' : `Add ${formatNgn(Number(depAmount) || 0)}`}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Withdraw Modal */}
      {modal === 'withdraw' && (
        <div className="modal-backdrop" onClick={() => setModal(null)}>
          <div className="modal-sheet" onClick={(e) => e.stopPropagation()}>
            <h2 style={{ fontSize: 17, fontWeight: 600, marginBottom: 4 }}>Withdraw to bank</h2>
            <div className="muted" style={{ fontSize: 13, marginBottom: 14 }}>
              Available: {formatNgn(wallet?.available_balance_ngn ?? 0)}
            </div>
            <form className="form-stack" onSubmit={handleWithdraw} autoComplete="off">
              <div className="field">
                <label>Bank</label>
                <Dropdown
                  id="dd-withdraw-bank"
                  value={wdrBank}
                  options={NIGERIAN_BANKS}
                  onChange={setWdrBank}
                />
              </div>
              <div className="field">
                <label htmlFor="input-wdr-nuban">Account number (10 digits)</label>
                <input
                  id="input-wdr-nuban"
                  className="input tabular"
                  type="text"
                  inputMode="numeric"
                  autoComplete="off"
                  maxLength={10}
                  placeholder="0123456789"
                  value={wdrAccountNum}
                  onChange={(e) => setWdrAccountNum(e.target.value.replace(/\D/g, '').slice(0, 10))}
                  required
                />
              </div>
              <div className="field">
                <label htmlFor="input-wdr-name">Account name</label>
                <input
                  id="input-wdr-name"
                  className="input"
                  autoComplete="off"
                  placeholder="Account holder name"
                  value={wdrAccountName}
                  onChange={(e) => setWdrAccountName(e.target.value)}
                  required
                />
              </div>
              <div className="field">
                <label htmlFor="input-wdr-amount">Amount (NGN)</label>
                <input
                  id="input-wdr-amount"
                  className="input tabular"
                  type="number"
                  min={1000}
                  max={wallet?.available_balance_ngn ?? 0}
                  value={wdrAmount}
                  onChange={(e) => setWdrAmount(e.target.value)}
                  required
                />
              </div>
              <div className="grid-2" style={{ marginTop: 6 }}>
                <button type="button" className="btn btn-secondary" onClick={() => setModal(null)}>Cancel</button>
                <button id="btn-confirm-withdraw" type="submit" className="btn btn-primary" disabled={busy}>
                  {busy ? 'Sending…' : `Withdraw ${formatNgn(Number(wdrAmount) || 0)}`}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
