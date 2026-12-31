// Warna dan font web. Dipakai untuk membuat gaya.css (perintahnya ada di wrangler.jsonc).
module.exports = {
  content: ["./index.html"],
  theme: {
    extend: {
      fontFamily: {
        serif: ['"Cormorant Garamond"', 'serif'],
        sans: ['"Plus Jakarta Sans"', 'sans-serif'],
      },
      colors: {
        ivory: {
          bg: '#FAF7F2',
          card: '#F2ECE3',
          border: '#E5DCCF',
          text: '#2B2420',
          muted: '#6E625B'
        },
        lux: {
          bg: '#0E0D0C',
          card: '#181614',
          border: '#2E2922',
          gold: '#D8B878',      // emas di latar gelap
          goldTua: '#8F6B2E',   // tulisan emas di latar terang, supaya gampang dibaca
          goldLight: '#EAD39C',
          text: '#F7F5F0',
          muted: '#A8A096'
        }
      }
    }
  }
};
