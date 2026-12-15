-- AVOVA Bem: linha digitável para facilitar o pagamento direto à concessionária.
alter table public.avova_bem_requests
  add column if not exists payment_code text;

comment on column public.avova_bem_requests.payment_code is
  'Linha digitável ou código de barras informado pelo solicitante para facilitar o pagamento da conta pelo voluntário.';
