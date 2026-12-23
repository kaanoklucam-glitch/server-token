// Shopify onayından dönüş: tüm parametreleri (state ve host dahil) olduğu gibi
// sayfaya taşır. hmac doğrulaması eksiksiz listeye ihtiyaç duyar.
export default function handler(req, res) {
  const query = new URL(req.url, 'http://localhost').searchParams;

  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Referrer-Policy', 'no-referrer');

  if (!query.get('code')) {
    return res.status(400).send('code parametresi eksik.');
  }

  return res.redirect(302, `/?${query.toString()}`);
}
