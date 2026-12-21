<?php

// SPDX-FileCopyrightText: 2026 Icinga GmbH <https://icinga.com>
// SPDX-License-Identifier: GPL-3.0-or-later

namespace Icinga\Module\Sso\ProvidedHook;

use GuzzleHttp\Client;
use Icinga\Application\Config;
use Icinga\Application\Hook\LoginButtonHook;
use Icinga\Application\Icinga;
use Icinga\Application\Logger;
use Icinga\Authentication\LoginButton;
use Icinga\Data\ConfigObject;
use Icinga\Util\Csp;
use Icinga\Util\Json;
use Icinga\Web\Session;
use ipl\Html\Attributes;
use ipl\Html\HtmlDocument;
use ipl\Html\HtmlElement;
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
            $class = 'sso-provider-' . static::cssClassSuffix($id);

            $content = new HtmlDocument();
            if (($icon = $section->get('icon')) !== null && $icon !== '') {
                $content->addHtml(HtmlElement::create('img', [
                    'class' => 'sso-icon',
                    'src'   => $icon,
                    'alt'   => ''
                ]));
            }

            if (($style = static::buttonStyle($section, $class)) !== null) {
                $content->addHtml(static::styleElement($style));
            }

            $content->addHtml(new Text(sprintf($this->translate('Login with %s'), $section->name)));

            $attributes = new Attributes();
            $attributes->add('class', $class);

            $buttons[$id] = new LoginButton(
                function () use ($section): void {
                    $this->login($section);
                },
                $content,
                $attributes
            );
        }

        return $buttons;
    }

    /**
     * Get a stable CSS class suffix for the given provider id
     *
     * The suffix derives from the providers.ini SECTION ID, never from the
     * button's position, so that per-provider CSS rules keep applying when
     * providers are reordered. Characters outside [a-z0-9] collapse into
     * single hyphens; ids that sanitize to nothing (e.g. non-ASCII only)
     * fall back to a stable hash of the id.
     *
     * @param string $id
     *
     * @return string
     */
    protected static function cssClassSuffix(string $id): string
    {
        $slug = trim((string) preg_replace('/[^a-z0-9]+/', '-', strtolower($id)), '-');
        if ($slug === '') {
            $slug = substr(sha1($id), 0, 8);
        }

        return $slug;
    }

    /**
     * Build the style rule applying the provider's configured button colors
     *
     * The optional `background` and `color` provider settings become a CSS
     * rule targeting the provider's stable class. Values are strictly
     * validated by {@link isValidCssColor}, so a provider section can only
     * ever contribute a color to its own button's rule, never arbitrary CSS.
     * Returns null if the provider has no valid color configuration.
     *
     * @param ConfigObject $section
     * @param string $class
     *
     * @return ?string
     */
    protected static function buttonStyle(ConfigObject $section, string $class): ?string
    {
        $declarations = '';
        foreach (['background', 'color'] as $property) {
            $value = $section->get($property);
            if ($value === null || $value === '') {
                continue;
            }

            if (! static::isValidCssColor($value)) {
                Logger::warning(
                    'Ignoring invalid CSS color "%s" for provider "%s": only hex colors,'
                    . ' rgb()/rgba()/hsl()/hsla() and color keywords are allowed',
                    $value,
                    $section->name
                );

                continue;
            }

            $declarations .= sprintf('%s: %s;', $property, $value);
        }

        if ($declarations === '') {
            return null;
        }

        return sprintf('button.%s { %s }', $class, $declarations);
    }

    /**
     * Check whether the given value is a safe CSS color
     *
     * Accepts hex colors, the rgb()/rgba()/hsl()/hsla() color functions and
     * color keywords, and rejects everything else. In particular anything
     * that could carry a url() or otherwise escape the generated style rule
     * is rejected.
     *
     * @param string $value
     *
     * @return bool
     */
    protected static function isValidCssColor(string $value): bool
    {
        return (bool) preg_match(
            '/\A(?:#[0-9a-fA-F]{3}|#[0-9a-fA-F]{4}|#[0-9a-fA-F]{6}|#[0-9a-fA-F]{8}'
            . '|(?:rgb|rgba|hsl|hsla)\([0-9.,%\s\/]+\)'
            . '|[a-zA-Z]{3,32})\z/',
            $value
        );
    }

    /**
     * Wrap the given CSS in a style element honored under a strict CSP
     *
     * Icinga Web's strict Content-Security-Policy blocks inline styles, so
     * the configured colors cannot be applied as style attributes. The
     * sanctioned channel for dynamic CSS is a nonce'd style element, and
     * {@link Csp::getStyleNonce()} is public for exactly this purpose. When
     * no nonce is set (strict CSP disabled), the element is emitted without
     * one and is simply applied as-is.
     *
     * The element rides inside the button's content: the login page offers
     * a module no other injection point than its login buttons, and style
     * elements apply document-wide regardless of their position.
     *
     * @param string $css
     *
     * @return HtmlElement
     */
    protected static function styleElement(string $css): HtmlElement
    {
        $attributes = [];
        $nonce = Csp::getStyleNonce();
        if ($nonce !== null) {
            $attributes['nonce'] = $nonce;
        }

        return HtmlElement::create(
            'style',
            $attributes,
            (new Text($css))->setEscaped(true)
        );
    }

    protected function login(ConfigObject $config): void
    {
        $openidCfg = Json::decode((new Client())->get($config->get('base_url'))->getBody()->getContents());

        $state = function_exists('openssl_random_pseudo_bytes')
            ? bin2hex(openssl_random_pseudo_bytes(16))
            : sprintf('%x', mt_rand());

        Session::getSession()->getNamespace('oidc')->set('login', (object) [
            'ctime'      => time(),
            'state'       => $state,
            'redirect'   => Url::fromRequest()->getParam('redirect'),
            'config'     => (object) $config->toArray(),
            'discovered' => $openidCfg
        ]);

        $claims = [$config->get('username_claim') => (object) ['essential' => true]];

        if ($config->get('map_groups') === 'y') {
            $claims[$config->get('groups_claim')] = null;
        }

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

        $response->redirectAndExit(Url::fromPath($openidCfg->authorization_endpoint, [
            'client_id'     => $config->get('client_id'),
            'scope'         => implode(' ', $scopes),
            'redirect_uri'  => $config->get('redirect_url'),
            'response_type' => 'code',
            'state'         => $state,
            'claims'        => Json::encode((object) ['id_token' => (object) $claims, 'userinfo' => (object) $claims])
        ]));
    }
}
