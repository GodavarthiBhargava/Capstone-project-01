module.exports = {
  async prove({ baseUrl }) {
    const post = async (email) => {
      const start = process.hrtime.bigint();
      const res = await fetch(`${baseUrl}/waitlist`, {
        method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ email }),
      });
      await res.text();
      return { status: res.status, ms: Number(process.hrtime.bigint() - start) / 1e6 };
    };
    if ((await post('sam.lee@mail.example.org')).status !== 202) throw new Error('signup does not work');
    // 32 characters; the time grows about twofold with each extra character.
    const slow = await post(`${'a'.repeat(31)}!`);
    return slow.ms > 1000;
  },
};
