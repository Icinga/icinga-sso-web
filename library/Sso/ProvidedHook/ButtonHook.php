<?php

// SPDX-FileCopyrightText: 2026 Icinga GmbH <https://icinga.com>
// SPDX-License-Identifier: GPL-3.0-or-later

namespace Icinga\Module\Sso\ProvidedHook;

use GuzzleHttp\Client;
use Icinga\Application\Config;
use Icinga\Application\Hook\LoginButtonHook;
use Icinga\Application\Icinga;
use Icinga\Authentication\LoginButton;
use Icinga\Data\ConfigObject;
use Icinga\Util\Json;
use Icinga\Web\Session;
use ipl\Html\Text;
use ipl\I18n\Translation;
use ipl\Stdlib\Str;
use ipl\Web\Url;

class ButtonHook extends LoginButtonHook
{
    use Translation;

    public function getButtons(): array
    {
        $buttons = [];

        foreach (Config::module('sso', 'providers') as $id => $section) {
            $buttons[$id] = new LoginButton(
                function () use ($section): void {
                    $this->login($section);
                },
                new Text(sprintf($this->translate('Login with %s'), $section->name))
            );
        }

        return $buttons;
    }

    protected function login(ConfigObject $config): void
    {
        $openidCfg = Json::decode((new Client())->get($config->get('base_url'))->getBody()->getContents());

        $state = function_exists('openssl_random_pseudo_bytes')
            ? bin2hex(openssl_random_pseudo_bytes(16))
            : sprintf('%x', mt_rand());

        Session::getSession()->getNamespace('oidc')->set('login', (object) [
            'ctime'      => time(),
            'state'      => $state,
            'redirect'   => Url::fromRequest()->getParam('redirect'),
            'config'     => (object) $config->toArray(),
            'discovered' => $openidCfg
        ]);

        $response = Icinga::app()->getResponse();
        $response->setHeader('X-Icinga-Redirect-Http', 'yes');

        // Many providers require the offline_access scope for refresh tokens.
        // Others don't know it at all and hard-reject it, but provide refresh tokens by default.
        // Hence, we must include offline_access in the default set, but strip it if it's not supported.
        // Same with the groups scope for group mapping.
        // scopes_supported is optional, so a provider without it gets all configured scopes.
        // https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata
        $scopes = Str::trimSplit($config->get('scopes'), ' ');

        if (is_array($openidCfg->scopes_supported ?? null)) {
            $scopes = array_intersect($scopes, $openidCfg->scopes_supported);
        }

        $params = [
            'client_id'     => $config->get('client_id'),
            'scope'         => implode(' ', $scopes),
            'redirect_uri'  => $config->get('redirect_url'),
            'response_type' => 'code',
            'state'         => $state
        ];

        // The claims parameter is optional and providers must announce support for it (default: false).
        // Some, e.g. Google, don't announce it, but still parse it and reject the request for parts they don't support.
        // Not sending it is safe: OidcController falls back to the userinfo endpoint for missing claims.
        // https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata
        // https://openid.net/specs/openid-connect-core-1_0.html#ClaimsParameter
        if (($openidCfg->claims_parameter_supported ?? false) === true) {
            $claims = [$config->get('username_claim') => (object) ['essential' => true]];

            if ($config->get('map_groups') === 'y') {
                $claims[$config->get('groups_claim')] = null;
            }

            $params['claims'] = Json::encode((object) ['id_token' => (object) $claims, 'userinfo' => (object) $claims]);
        }

        $response->redirectAndExit(Url::fromPath($openidCfg->authorization_endpoint, $params));
    }
}
