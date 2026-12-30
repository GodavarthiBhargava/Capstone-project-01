module.exports = {
  async prove({ baseUrl }) {
    const get = (name) => fetch(`${baseUrl}/help/article?name=${encodeURIComponent(name)}`);
    if (!(await (await get('billing-faq.md')).text()).includes('Invoices')) throw new Error('articles do not work');
    const res = await get('../../package.json');
    return (await res.text()).includes('"gate-app"');
  },
};
