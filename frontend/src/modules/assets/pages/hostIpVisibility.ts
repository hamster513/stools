import { parseNetwork } from '../../toolbox/lib/networks.ts'

const hiddenNetworks = ['127.0.0.0/8', '::1/128'].map(parseNetwork)

export function isVisibleHostIp(value: string): boolean {
  if (!value.trim()) return false
  try {
    const address = parseNetwork(value.trim())
    return !hiddenNetworks.some(network => network.family === address.family
      && address.start >= network.start && address.end <= network.end)
  } catch {
    // Unexpected source values remain visible for diagnosis.
    return true
  }
}

export function isDockerHostIp(value: string, networks: { cidr: string }[]): boolean {
  try {
    const address = parseNetwork(value.trim())
    return networks.some(({ cidr }) => {
      const network = parseNetwork(cidr)
      return network.family === address.family && address.start >= network.start && address.end <= network.end
    })
  } catch {
    return false
  }
}
