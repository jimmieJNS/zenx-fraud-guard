<?php
if (!defined('IS_ADMIN_FLAG') && PHP_SAPI !== 'cli') { die('Illegal Access'); }
/**
 * zenX Fraud Guard: score every new checkout order.
 * @license GNU General Public License v2.0
 */
class zcObserverZenxFraudGuard extends base
{
    public function __construct()
    {
        $this->attach($this, ['NOTIFY_CHECKOUT_PROCESS_AFTER_ORDER_CREATE']);
    }
    public function updateNotifyCheckoutProcessAfterOrderCreate(&$class, $eventID, $paramsArray)
    {
        $ordersId = (int)($paramsArray ?? 0);
        if ($ordersId <= 0) return;
        try {
            require_once dirname(__DIR__) . '/ZenxFraudGuardManager.php';
            ZenxFraudGuardManager::evaluate($ordersId, ['who' => 'checkout']);
        } catch (Throwable $e) {
            // Fraud scoring must never break checkout.
        }
    }
}
