// Stand-in for virtual:pwa-register/react in GitHub Pages builds, which ship public/coi.js as the
// service worker instead of the offline one (a scope holds only one service worker).
export function useRegisterSW(_options?: unknown) {
  return {
    needRefresh: [false, () => {}] as [boolean, (value: boolean) => void],
    offlineReady: [false, () => {}] as [boolean, (value: boolean) => void],
    updateServiceWorker: async (_reloadPage?: boolean) => {},
  }
}
