import Helpers from './lib/helpers.mjs'

const tags = ['server-ce', 'server-pro']
const indexes = [
  {
    key: { 'oidc.issuer': 1, 'oidc.subject': 1 },
    name: 'oidc_issuer_subject_unique',
    unique: true,
    partialFilterExpression: {
      'oidc.issuer': { $type: 'string' },
      'oidc.subject': { $type: 'string' },
    },
  },
]

export default {
  tags,
  async migrate({ db }) {
    await Helpers.addIndexesToCollection(db.users, indexes)
  },
  async rollback({ db }) {
    await Helpers.dropIndexesFromCollection(db.users, indexes)
  },
}
