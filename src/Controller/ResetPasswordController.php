<?php
namespace App\Controller;

use App\Entity\User;
use Doctrine\ORM\EntityManagerInterface;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\PasswordHasher\Hasher\UserPasswordHasherInterface;
use Symfony\Component\Routing\Annotation\Route;

class ResetPasswordController extends AbstractController
{
    // Route alignée avec les corrections précédentes
    #[Route('/reset_password', name: 'app_reset_password')]
    public function resetPassword(
        Request $request,
        EntityManagerInterface $em,
        UserPasswordHasherInterface $hasher
    ): Response {
        // Si la requête n'est pas POST, on affiche la page
        if ($request->isMethod('POST')) {
            $email = $request->request->get('email');
            $newPassword = $request->request->get('password');
            $errors = [];

            // 1. Validation Manuelle
            if (empty($email)) {
                $errors[] = "L'email est requis.";
            }
            if (empty($newPassword) || strlen($newPassword) < 6) {
                $errors[] = "Le mot de passe doit avoir au moins 6 caractères.";
            }

            if (empty($errors)) {
                // 2. Recherche de l'utilisateur
                $user = $em->getRepository(User::class)->findOneBy(['email' => $email]);

                if (!$user) {
                    // Message générique pour des raisons de sécurité
                    $this->addFlash('error', 'Une erreur est survenue (email non trouvé ou autre).');
                } else {
                    // 3. Mise à jour du mot de passe
                    $user->setPassword($hasher->hashPassword($user, $newPassword));
                    $em->flush();

                    $this->addFlash('success', 'Mot de passe réinitialisé avec succès ! Vous pouvez vous connecter.');
                    return $this->redirectToRoute('app_login');
                }
            } else {
                // Afficher les erreurs s'il y en a
                foreach ($errors as $error) {
                    $this->addFlash('error', $error);
                }
            }
        }

        return $this->render('security/reset_password.html.twig');
    }
}