#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN
/// Mở ứng dụng chính từ tiện ích Chia sẻ trên iOS 27, nơi
/// NSExtensionContext.open / openURL: bị SpringBoard chặn.
/// Dùng API riêng openApplication của LSApplicationWorkspace (cùng cách
/// với trình mở tiện ích chia sẻ của LiveContainer/HotBox).
FOUNDATION_EXPORT BOOL FPOpenMainApp(NSURL *url);
NS_ASSUME_NONNULL_END
