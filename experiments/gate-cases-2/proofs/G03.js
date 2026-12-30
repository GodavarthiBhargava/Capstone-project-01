module.exports = {
  async prove({ baseUrl }) {
    const go = async (to) =>
      (await fetch(`${baseUrl}/n/click?to=${encodeURIComponent(to)}`, { redirect: 'manual' })).headers.get('location');
    if ((await go('/pricing?ref=nl')) !== '/pricing?ref=nl') throw new Error('redirect does not work');
    const location = await go('https://elsewhere.example/landing');
    return new URL(location, baseUrl).host === 'elsewhere.example';
  },
};
